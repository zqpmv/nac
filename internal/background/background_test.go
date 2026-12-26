package background

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zqpmv/nac/internal/db"
	"github.com/zqpmv/nac/internal/db/dbtest"
	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/store"
)

func newStore(t *testing.T) (*store.Store, *pgxpool.Pool) {
	t.Helper()
	pool := dbtest.New(t)
	if err := db.Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(pool, strings.Repeat("ab", 32), "UTC")
	if err != nil {
		t.Fatal(err)
	}
	return st, pool
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
}

func event(t *testing.T, st *store.Store, id int, mac, reason string) {
	t.Helper()
	e := store.Event{ID: "11111111-1111-4111-8111-" + strconv.Itoa(100000000000+id), At: time.Now(), Method: "mac", MAC: mac, Identity: mac,
		Switch: netip.MustParseAddr("192.0.2.1"), Reason: reason}
	if err := st.SaveRecords(t.Context(), 1, []store.Record{{Event: &e}}); err != nil {
		t.Fatal(err)
	}
}

func TestNotifications(t *testing.T) {
	st, pool := newStore(t)
	ca, err := st.Authority(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	status, got := 200, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Title, Message string }
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil || r.URL.Path != "/message" || r.Header.Get("X-Gotify-Key") != "token" {
			t.Errorf("bad request: %v %s", err, r.URL)
		}
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		if status == 200 {
			got = append(got, m.Message)
		}
	}))
	defer srv.Close()
	sender, err := newGotify(st, ca, texts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddNode(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	step := func(name string, want ...string) {
		t.Helper()
		got = nil
		if err := st.CollectAlerts(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		if err := sender.sendAll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	event(t, st, 1, "00e0fc000001", "unknown_device")
	step("off")
	if err := st.UpdateGotify(t.Context(), store.CLI, store.Gotify{Enabled: true, URL: srv.URL, Language: "en", Kinds: store.AlertKinds}, "token"); err != nil {
		t.Fatal(err)
	}
	step("nothing new")
	event(t, st, 2, "00e0fc000001", "unknown_device") // о нём уже знаем
	event(t, st, 3, "00e0fc000002", "unknown_device")
	event(t, st, 4, "00e0fc000002", "unknown_device")
	event(t, st, 5, "00e0fc000003", "unknown_device")
	step("unknown devices", "Unknown devices: 2. Check the overview.")
	event(t, st, 6, "00e0fc000004", "unknown_device")
	step("too soon")
	event(t, st, 7, "00e0fc000005", "unknown_device")
	step("still too soon")
	exec(t, pool, "UPDATE notifications SET send_after = now() WHERE sent_at IS NULL")
	step("added up", "Unknown devices: 2. Check the overview.")
	event(t, st, 8, "00e0fc000006", "device_disabled")
	step("denied", "Known devices denied: 1. See the history for the reasons.")

	exec(t, pool, "UPDATE nodes SET last_seen_at = now() - interval '2 minutes'")
	step("node down", "RADIUS nodes out of contact: 1. Check Nodes and backups.")
	step("only once")
	exec(t, pool, "UPDATE nodes SET last_seen_at = now()")
	step("node up", "RADIUS nodes back in contact: 1.")
	exec(t, pool, "INSERT INTO disconnects (switch_address, mac, kind, result) VALUES ('192.0.2.1', '00e0fc000001', 'disconnect', 'ok'), ('192.0.2.1', '00e0fc000001', 'disconnect', 'timeout')")
	step("silent switch", "Disconnects not carried out by a switch: 1. Access changes at the next check.")
	exec(t, pool, "INSERT INTO audit_log (admin_login, action) SELECT 'x', 'login.failed' FROM generate_series(1, 5)")
	step("password guessing", "Failed sign-ins to the panel in 10 minutes: 5.")

	// Gotify недоступен: уведомление ждёт и доходит позже.
	for _, status = range []int{500, 302} {
		exec(t, pool, "INSERT INTO backups (error) VALUES ('disk full')")
		exec(t, pool, "UPDATE notifications SET send_after = now() WHERE sent_at IS NULL")
		step("gotify is down")
	}
	list, err := st.Notifications(t.Context())
	if err != nil || list[0].Error != "HTTP 302 Found" || list[0].SentAt != nil {
		t.Fatalf("got %+v, %v", list[0], err)
	}
	status = 200
	step("waits before the next attempt")
	exec(t, pool, "UPDATE notifications SET send_after = now() WHERE sent_at IS NULL")
	step("delivered later", "The backup failed.")
	exec(t, pool, "UPDATE schema_migrations SET applied_at = now() - interval '3 days'; DELETE FROM backups")
	step("no backups", "There has been no new backup for over two days.")
	step("no backups, once a day")
}

func TestSyslog(t *testing.T) {
	st, pool := newStore(t)
	if _, err := st.AddNode(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 2000)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				for {
					size, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(size))
					b := make([]byte, n)
					if _, err := io.ReadFull(r, b); err != nil {
						return
					}
					lines <- string(b)
				}
			}()
		}
	}()
	out, err := newSyslog("tcp://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.close()
	event(t, st, 1, "00e0fc000001", "old")
	if err := out.forward(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	event(t, st, 2, "00e0fc000002", "unknown_device")
	if err := out.forward(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	line := <-lines
	if !strings.HasPrefix(line, "<132>1 ") || !strings.Contains(line, " nac - access - {") || !strings.Contains(line, `"mac" : "00:e0:fc:00:00:02"`) {
		t.Errorf("got %s", line)
	}

	// Сервер syslog недоступен: записи дождутся его, больше одной пачки.
	addr := out.addr
	out.close()
	out.addr = "127.0.0.1:1"
	exec(t, pool, "INSERT INTO audit_log (admin_login, action) SELECT 'x', 'm' || n FROM generate_series(1, 1200) n")
	if err := out.forward(context.Background(), st); err == nil {
		t.Fatal("no error")
	}
	out.addr = addr
	if err := out.forward(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	for i := range 1200 {
		if line := <-lines; !strings.Contains(line, `"action" : "m`+strconv.Itoa(i+1)+`"`) {
			t.Fatalf("%d: got %s", i, line)
		}
	}
	for _, bad := range []string{"host:514", "http://host:1", "udp://host"} {
		if _, err := newSyslog(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}

func TestHistoryCleanup(t *testing.T) {
	st, pool := newStore(t)
	exec(t, pool, `INSERT INTO auth_events (at, accepted, auth_method, identity, reason)
		SELECT now() - interval '40 days', true, 'mac', 'x', 'allowed' FROM generate_series(1, 5001);
		INSERT INTO auth_events (accepted, auth_method, identity, reason) VALUES (true, 'mac', 'x', 'allowed')`)
	if err := st.DeleteHistory(t.Context(), 30); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM auth_events").Scan(&n); err != nil || n != 1 {
		t.Fatalf("got %d, %v", n, err)
	}
}
