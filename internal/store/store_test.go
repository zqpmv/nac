package store

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/db"
	"github.com/zqpmv/nac/internal/db/dbtest"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	pool := dbtest.New(t)
	if err := db.Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return open(t, pool, "ab")
}

func open(t *testing.T, pool *pgxpool.Pool, key string) *Store {
	t.Helper()
	s, err := New(pool, strings.Repeat(key, 32), "UTC")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *Store) exec(t *testing.T, sql string) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(), sql); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorityIsCreatedOnce(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	prints := make(chan string, 4)
	for range cap(prints) {
		go func() {
			ca, err := s.Authority(ctx)
			if err != nil {
				t.Error(err)
				prints <- ""
				return
			}
			prints <- ca.Fingerprint()
		}()
	}
	first := <-prints
	for range cap(prints) - 1 {
		if p := <-prints; p != first || p == "" {
			t.Fatalf("different authorities: %q, %q", first, p)
		}
	}
	if _, err := open(t, s.pool, "cd").Authority(ctx); err == nil {
		t.Fatal("opened with a wrong master key")
	}
}

func TestSnapshot(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	s.exec(t, `
		INSERT INTO vlans VALUES (10, 'office'), (99, 'guest');
		INSERT INTO device_groups (name) VALUES ('staff');
		INSERT INTO devices (auth_method, name, group_id) VALUES ('certificate', 'pc-01', 1);
		INSERT INTO devices (auth_method, name, mac, enabled) VALUES ('mac', 'printer', '00:e0:fc:12:34:56', false);
		INSERT INTO policies (priority, name, group_id, weekdays, time_from, time_to, action, vlan_id) VALUES (20, 'staff', 1, '{1,5}', '09:00', '18:30', 'allow', 10);
		INSERT INTO policies (priority, name, action, port) VALUES (10, 'first', 'deny', 'p1');
		INSERT INTO policies (priority, name, action, enabled) VALUES (5, 'off', 'deny', false);
		UPDATE settings SET quarantine_vlan_id = 99;`)
	address := netip.MustParseAddr("192.0.2.1")
	const secret = "0123456789abcdef"
	_, err := s.CreateSwitch(ctx, CLI, Switch{Name: "sw", Address: address, Enabled: true, Platform: PlatformOther}, secret)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := s.Authority(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueCertificate(ctx, CLI, ca, "pc-01"); err != nil {
		t.Fatal(err)
	}
	before, err := s.SnapshotVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := s.IssueCertificate(ctx, CLI, ca, "pc-01")
	if err != nil {
		t.Fatal(err)
	}

	got, version, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := access.Snapshot{
		Timezone: "UTC", QuarantineVLAN: 99, AutoDisconnect: true,
		Switches: []access.Switch{{ID: 1, Address: address, Secret: secret}},
		Devices: []access.Device{
			{ID: 1, Method: "certificate", Name: "pc-01", GroupID: 1, Enabled: true, Serial: pair.Cert.SerialNumber.Text(16)},
			{ID: 2, Method: "mac", Name: "printer", MAC: "00e0fc123456"},
		},
		Policies: []access.Policy{
			{ID: 2, Port: "p1", Weekdays: []int{}},
			{ID: 1, GroupID: 1, Weekdays: []int{1, 5}, Hours: &access.Hours{From: 540, To: 1110}, VLAN: 10},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if version == before {
		t.Error("version did not change with a new certificate")
	}
	if now, _ := s.SnapshotVersion(ctx); now != version {
		t.Errorf("version %q, snapshot has %q", now, version)
	}
	if _, err := s.IssueCertificate(ctx, CLI, ca, "printer"); !errors.Is(err, ErrNotFound) {
		t.Errorf("certificate for a mac device: %v", err)
	}
}

func TestCreateSwitchRejectsUnsafeSecret(t *testing.T) {
	s := testStore(t)
	for _, bad := range []string{"short", strings.Repeat("a", 65), "sixteen-chars\"}\nx"} {
		if _, err := s.CreateSwitch(context.Background(), CLI, Switch{Name: "sw", Address: netip.MustParseAddr("192.0.2.1"), Platform: PlatformOther}, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNodes(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	old, err := s.AddNode(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.AddNode(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateNode(ctx, old); !errors.Is(err, ErrNotFound) {
		t.Errorf("replaced secret: %v", err)
	}
	if id, err := s.AuthenticateNode(ctx, secret); err != nil || id != 1 {
		t.Errorf("got %d, %v", id, err)
	}
	s.exec(t, "UPDATE nodes SET enabled = false")
	if _, err := s.AuthenticateNode(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabled node: %v", err)
	}
}

func TestSaveEvents(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if _, err := s.AddNode(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	good := Event{ID: "11111111-1111-4111-8111-111111111111", At: time.Now(), Method: "mac", Identity: "x", MAC: "00-e0-fc-12-34-56",
		Switch: netip.MustParseAddr("192.0.2.1"), Reason: "allowed", DeviceID: 404, PolicyID: 404}
	// Имя пользователя приходит из сети и может содержать что угодно.
	odd := Event{ID: "22222222-2222-4222-8222-222222222222", At: time.Now(), Method: "?", Identity: "a\x00\xff" + strings.Repeat("ы", 300), MAC: "junk"}
	for range 2 {
		if err := s.SaveRecords(ctx, 1, []Record{{Event: &good}, {Event: &odd}}); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM auth_events WHERE node_id = 1 AND device_id IS NULL").Scan(&n); err != nil || n != 2 {
		t.Fatalf("got %d, %v", n, err)
	}
}
