package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base32"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/zqpmv/nac/internal/auth"
	"github.com/zqpmv/nac/internal/db"
	"github.com/zqpmv/nac/internal/db/dbtest"
	"github.com/zqpmv/nac/internal/store"
)

const password = "correct horse battery"

type panel struct {
	t     *testing.T
	url   string
	store *store.Store

	transport http.RoundTripper
}

func newPanel(t *testing.T) *panel {
	t.Helper()
	pool, ctx := dbtest.New(t), context.Background()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(pool, strings.Repeat("ab", 32), "Asia/Jerusalem")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := st.Authority(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(st, ca, Config{Version: "test", Timezone: "Asia/Jerusalem", Names: []string{"localhost", "192.0.2.100"}, MetricsToken: "metrics-token"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &panel{t, srv.URL, st, srv.Client().Transport}
}

// browser помнит cookie, как настоящий браузер.
type browser struct {
	*panel
	client *http.Client
	secret []byte
}

func (p *panel) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{panel: p, client: &http.Client{Transport: p.transport, Jar: jar}}
}

func (b *browser) do(r *http.Request) (int, string, string) {
	b.t.Helper()
	r.Header.Set("Accept-Language", "ru")
	resp, err := b.client.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Request.URL.Path, string(body)
}

func (b *browser) get(path string) (int, string, string) {
	b.t.Helper()
	r, _ := http.NewRequest("GET", b.url+path, nil)
	return b.do(r)
}

func (b *browser) post(path string, form ...string) (int, string, string) {
	b.t.Helper()
	v := url.Values{}
	for i := 0; i < len(form); i += 2 {
		v.Add(form[i], form[i+1])
	}
	r, _ := http.NewRequest("POST", b.url+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(r)
}

// want отправляет форму и проверяет, где в итоге оказался браузер и что увидел.
func (b *browser) want(status int, path, text string, to string, form ...string) string {
	b.t.Helper()
	code, at, body := b.post(to, form...)
	if code != status || at != path || !strings.Contains(body, text) {
		b.t.Fatalf("POST %s %v: got %d at %s, want %d at %s with %q\n%s", to, form, code, at, status, path, text, body)
	}
	return body
}

var secretRe = regexp.MustCompile(`<code class="secret">([^<]+)</code>`)

func (b *browser) code(offset int64) string {
	return auth.TOTPCode(b.secret, time.Now().Unix()/30+offset)
}

// enroll подключает приложение на странице одноразового кода и возвращает резервные коды.
func (b *browser) enroll() []string {
	b.t.Helper()
	_, at, body := b.get("/verify")
	m := secretRe.FindStringSubmatch(body)
	if at != "/verify" || m == nil {
		b.t.Fatalf("no secret at %s: %s", at, body)
	}
	b.secret, _ = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m[1])
	body = b.want(200, "/verify", "Резервные коды", "/verify", "code", b.code(-1))
	var codes []string
	for _, m := range regexp.MustCompile(`<li><code>([^<]+)`).FindAllStringSubmatch(body, -1) {
		codes = append(codes, m[1])
	}
	return codes
}

func (p *panel) owner() (*browser, []string) {
	p.t.Helper()
	b := p.browser()
	b.want(200, "/verify", "Отсканируйте", "/setup", "code", p.store.SetupCode(), "login", "Boss", "password", password, "repeat", password)
	return b, b.enroll()
}

func TestSignIn(t *testing.T) {
	p := newPanel(t)
	b := p.browser()
	if _, at, _ := b.get("/devices"); at != "/setup" {
		t.Fatalf("no owner yet, but browser is at %s", at)
	}
	b.want(422, "/setup", "Код первого запуска не подошёл", "/setup", "code", "x", "login", "boss", "password", password, "repeat", password)
	b.want(422, "/setup", "не короче 12", "/setup", "code", p.store.SetupCode(), "login", "boss", "password", "short", "repeat", "short")
	b.want(422, "/setup", "не совпали", "/setup", "code", p.store.SetupCode(), "login", "boss", "password", password, "repeat", "x")

	owner, codes := p.owner()
	if _, _, body := owner.get("/"); !containsAll(body, []string{"Первые шаги", `<li><a href="/switches/new">`}) {
		t.Error("the overview does not show the first steps")
	}
	if len(codes) != 10 {
		t.Fatalf("recovery codes: %v", codes)
	}
	if _, at, body := owner.get("/"); at != "/" || !strings.Contains(body, "Незнакомые устройства") {
		t.Fatalf("at %s: %s", at, body)
	}
	if _, at, _ := b.get("/setup"); at != "/login" {
		t.Error("setup works twice")
	}

	b.want(422, "/login", "Неверный логин или пароль", "/login", "login", "boss", "password", "wrong")
	b.want(422, "/login", "Неверный логин или пароль", "/login", "login", "nobody", "password", password)
	b.want(200, "/verify", "шесть цифр из приложения", "/login", "login", "BOSS", "password", password)
	// Одного пароля мало.
	if _, at, _ := b.get("/devices"); at != "/verify" {
		t.Fatalf("password alone opened %s", at)
	}
	b.secret = owner.secret
	b.want(422, "/verify", "Код не подошёл", "/verify", "code", b.code(-1)) // уже использован
	b.want(200, "/", "Обзор", "/verify", "code", strings.ToUpper(codes[0]))
	b.want(200, "/login", "Вход", "/logout")
	b.want(200, "/verify", "", "/login", "login", "boss", "password", password)
	b.want(422, "/verify", "Код не подошёл", "/verify", "code", codes[0]) // резервный код одноразовый
	b.want(200, "/", "Обзор", "/verify", "code", b.code(0))

	// Перебор останавливается, даже если потом ввести верный пароль.
	guesser := p.browser()
	for range 5 {
		guesser.post("/login", "login", "boss", "password", "wrong")
	}
	guesser.want(422, "/login", "Слишком много ошибок", "/login", "login", "boss", "password", password)
}

func TestCrossSiteRequestIsRejected(t *testing.T) {
	b, _ := newPanel(t).owner()
	r, _ := http.NewRequest("POST", b.url+"/logout", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if code, _, _ := b.do(r); code != http.StatusForbidden {
		t.Fatalf("got %d", code)
	}
	if _, at, _ := b.get("/"); at != "/" {
		t.Error("session ended")
	}
}

// Путь администратора из плана: от первого входа до выпуска сертификата.
func TestFromSignInToCertificate(t *testing.T) {
	b, _ := newPanel(t).owner()
	b.want(200, "/settings", "Сохранено", "/settings", "action", "vlan-create", "id", "10", "name", "office")
	b.want(200, "/settings", "", "/settings", "action", "vlan-create", "id", "99", "name", "guest")
	b.want(422, "/settings", "Такое имя, адрес или номер уже есть", "/settings", "action", "vlan-create", "id", "10", "name", "x")
	b.want(200, "/settings", `value="99" selected`, "/settings", "action", "save", "quarantine", "99", "observe", "0")
	b.want(200, "/groups", "staff", "/groups", "action", "create", "name", "staff")
	b.want(422, "/switches/new", "Укажите IP-адрес", "/switches/new", "name", "sw-1", "address", "nope")
	b.want(200, "/switches/1", "sw-1", "/switches/new", "name", "sw-1", "address", "192.0.2.1", "platform", "huawei-v600", "enabled", "1", "authenticator", "1")
	if body := b.want(200, "/switches/1", "", "/switches/1", "action", "reveal"); len(secretRe.FindStringSubmatch(body)[1]) != 32 {
		t.Error("no secret")
	}
	b.want(422, "/policies/new", "Выберите VLAN или запрет", "/policies/new", "name", "staff")
	b.want(200, "/policies", "пн, пт, 09:00–18:00", "/policies/new", "name", "staff", "group", "1", "switch", "1", "weekday", "1", "weekday", "5",
		"from", "09:00", "to", "18:00", "vlan", "10", "enabled", "1")
	b.want(200, "/policies", "Запретить доступ", "/policies/new", "name", "rest", "vlan", "deny", "enabled", "1")
	body := b.want(200, "/policies", "", "/policies", "id", "2", "action", "up")
	if strings.Index(body, ">rest<") > strings.Index(body, ">staff<") {
		t.Error("policy did not move")
	}
	b.want(422, "/groups", "используется", "/groups", "action", "delete", "id", "1")

	b.want(422, "/devices/new", "Имя компьютера", "/devices/new", "method", "certificate", "name", "bad name")
	b.want(200, "/devices/1", "2027-01-31T18:00", "/devices/new", "method", "certificate", "name", "PC-01", "group", "1", "enabled", "1", "expires", "2027-01-31T18:00")
	b.want(422, "/devices/1", "только латинские", "/devices/1", "action", "certificate", "password", "пароль на русском")
	_, _, archive := b.post("/devices/1", "action", "certificate", "password", password)
	checkArchive(t, archive)
	if _, _, body := b.get("/devices"); strings.Contains(body, "не выпущен") || !strings.Contains(body, "pc-01") {
		t.Errorf("list: %s", body)
	}
	_, _, body = b.get("/audit")
	for _, want := range []string{"сертификат выпущен", "ключ RADIUS показан", "администратор добавлен", "политика перемещена"} {
		if !strings.Contains(body, want) {
			t.Errorf("audit log has no %q", want)
		}
	}
	b.want(200, "/devices", "Устройств не найдено", "/devices/1", "action", "delete")
}

func checkArchive(t *testing.T, archive string) {
	t.Helper()
	zr, err := zip.NewReader(strings.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatalf("%v: %.300s", err, archive)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		r, _ := f.Open()
		files[f.Name], _ = io.ReadAll(r)
	}
	if _, cert, chain, err := pkcs12.DecodeChain(files["pc-01.p12"], password); err != nil || cert.Subject.CommonName != "pc-01" || len(chain) != 2 {
		t.Errorf("p12: %v", err)
	}
	for _, name := range []string{"ca.crt", "issuing.crt", "readme.txt"} {
		if len(files[name]) == 0 {
			t.Errorf("no %s", name)
		}
	}
	ps := files["enroll-windows.ps1"]
	if !bytes.HasPrefix(ps, []byte("\ufeff")) || !bytes.Contains(ps, []byte(`\pc-01.p12`)) || !bytes.Contains(ps, []byte("Пароль сертификата")) ||
		!regexp.MustCompile(`<TrustedRootCA>([0-9a-f]{2} ){19}[0-9a-f]{2}<`).Match(ps) {
		t.Errorf("windows script:\n%s", ps)
	}
	if sh := files["enroll-linux.sh"]; !bytes.HasPrefix(sh, []byte("#!/bin/sh")) || bytes.Contains(sh, []byte("{{")) || !bytes.Contains(sh, []byte("802-1x.optional yes")) {
		t.Errorf("linux script:\n%s", sh)
	}
}

func TestHistoryAndUnknownDevices(t *testing.T) {
	p, ctx := newPanel(t), context.Background()
	b, _ := p.owner()
	b.want(200, "/devices/1", "", "/devices/new", "method", "mac", "mac", "00:e0:fc:00:00:01", "name", "printer")
	if _, err := p.store.AddNode(ctx, "local"); err != nil {
		t.Fatal(err)
	}
	event := func(n string, e store.Event) store.Record {
		e.ID, e.At, e.Method, e.Switch = "11111111-1111-4111-8111-11111111111"+n, time.Now(), "mac", netip.MustParseAddr("192.0.2.1")
		return store.Record{Event: &e}
	}
	if err := p.store.SaveRecords(ctx, 1, []store.Record{
		event("1", store.Event{Accepted: true, DeviceID: 1, MAC: "00e0fc000001", VLAN: 20, Reason: "allowed", Port: "GigabitEthernet0/0/1"}),
		event("2", store.Event{MAC: "00e0fc000002", Identity: "<b>x</b>", Reason: "unknown_device"}),
		event("3", store.Event{Accepted: true, Observed: true, MAC: "00e0fc000001", DeviceID: 1, Reason: "reason_from_a_newer_node"}),
	}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]string{
		"/":                         {"00:e0:fc:00:00:02", "/devices/new?method=mac&amp;mac=00%3ae0%3afc%3a00%3a00%3a02"},
		"/history":                  {"printer", "GigabitEthernet0/0/1", "&lt;b&gt;x", "незнакомое устройство", "reason_from_a_newer_node"},
		"/history?q=00-E0-fc-00-02": {"Записей нет"},
		"/history?q=e0fc.0000.02":   {"незнакомое устройство"},
		"/history?result=observed":  {"reason_from_a_newer_node"},
	} {
		if code, _, body := b.get(path); code != 200 || !containsAll(body, want) {
			t.Errorf("%s: %d, want %v\n%s", path, code, want, body)
		}
	}
	// Ссылки не должны наследовать цель автоматического обновления, поэтому внутри его элемента пусто.
	for _, path := range []string{"/", "/history", "/sessions", "/settings/notifications"} {
		if _, _, body := b.get(path); !regexp.MustCompile(`<div hidden hx-get="[^>]+></div>`).MatchString(body) || strings.Count(body, "hx-target") != 1 {
			t.Errorf("%s: wrong automatic refresh", path)
		}
	}
	// Поиск и карточка объясняют отказ и подсказывают, что делать.
	for path, want := range map[string][]string{
		"/search":                     {"Введите имя, MAC или IP"},
		"/search?q=nothing":           {"Ничего не найдено"},
		"/search?q=00E0.FC00.0002":    {"Если оно ваше, заведите его", "/devices/new?method=mac&amp;mac=00%3ae0%3afc%3a00%3a00%3a02"},
		"/search?q=printer":           {`href="/devices/1"`, "Последняя попытка"},
		"/devices/1":                  {"Не в сети", "GigabitEthernet0/0/1"},
		"/history?result=denied&q=00": {`href="/search?q=00%3ae0%3afc%3a00%3a00%3a02"`},
	} {
		if code, _, body := b.get(path); code != 200 || !containsAll(body, want) {
			t.Errorf("%s: %d, want %v\n%s", path, code, want, body)
		}
	}
	if _, _, body := b.get("/"); strings.Contains(body, "00:e0:fc:00:00:01") {
		t.Error("known device is listed as unknown")
	}
}

func TestSessionsAndSwitchSetup(t *testing.T) {
	p, ctx := newPanel(t), context.Background()
	b, _ := p.owner()
	if _, err := p.store.AddNode(ctx, "local"); err != nil {
		t.Fatal(err)
	}
	b.want(200, "/switches/1", "", "/switches/new", "name", "sw", "address", "192.0.2.1", "platform", "huawei-v600", "enabled", "1")
	u := store.SessionUpdate{At: time.Now(), Status: store.StatusStart, Switch: netip.MustParseAddr("192.0.2.1"), ID: "s1",
		MAC: "00e0fc000001", IP: "10.0.0.7", Port: "GE1/0/5", BytesIn: 5 << 20}
	if err := p.store.SaveRecords(ctx, 1, []store.Record{{Session: &u}}); err != nil {
		t.Fatal(err)
	}
	if _, _, body := b.get("/sessions"); !containsAll(body, []string{"00:e0:fc:00:00:01", "10.0.0.7", "GE1/0/5", "5.0 МБ", "Перезапустить порт"}) {
		t.Errorf("sessions:\n%s", body)
	}
	if _, _, body := b.get("/search?q=10.0.0.7"); !strings.Contains(body, "GE1/0/5") {
		t.Error("search by IP does not show the session")
	}
	b.want(200, "/sessions", "ожидает", "/sessions", "id", "1", "action", "bounce")
	b.want(422, "/sessions", "уже закончился", "/sessions", "id", "404", "action", "disconnect")
	b.want(400, "/sessions", "", "/sessions", "id", "1", "action", "reboot")

	const setup = "/switches/1/setup"
	b.want(422, setup, "Сначала добавьте VLAN", setup, "server", "192.0.2.100", "ports", "GE1/0/1")
	for i := range 12 {
		if err := p.store.AddVLAN(ctx, store.CLI, store.VLAN{ID: 10 + i, Name: "v" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	b.want(422, setup, "Укажите порты", setup, "server", "192.0.2.100", "ports", "GE1/0/1\nsave")
	if _, _, body := b.get(setup); !strings.Contains(body, `value="192.0.2.100"`) {
		t.Error("server address is not filled in")
	}
	body := b.want(200, setup, "", setup, "server", "192.0.2.100", "second", "192.0.2.101", "ports", "GE1/0/1-3, GE1/0/9", "fallback", "11")
	if !containsAll(body, []string{"radius local-ip 192.0.2.1\n", "vlan batch 10 11 12 13 14 15 16 17 18 19\nvlan batch 20 21\n", "interface GE1/0/3\n", "authentication 192.0.2.101 1812 weight 40\n", "radius-server authorization 192.0.2.101 shared-key",
		"interface GE1/0/9\n", " port hybrid untagged vlan 20 21\n", "authorize vlan 11\n", "Держите открытой консоль"}) || strings.Contains(body, "GE1/0/4") {
		t.Errorf("commands:\n%s", body)
	}
	if strings.Contains(body, "server-source") || strings.Contains(body, "undo port default vlan") || strings.Contains(body, "testuser") {
		t.Errorf("V600 got V200 commands:\n%s", body)
	}

	b.want(200, "/switches/2", "", "/switches/new", "name", "sw-v200", "address", "192.0.2.2", "platform", "huawei-v200", "enabled", "1", "authenticator", "1")
	const v200 = "/switches/2/setup"
	body = b.want(200, v200, "", v200, "server", "192.0.2.100", "ports", "GigabitEthernet0/0/25", "fallback", "11")
	if !containsAll(body, []string{"authentication 192.0.2.100 1812 source ip-address 192.0.2.2 weight 80\n", "accounting 192.0.2.100 1813 source ip-address 192.0.2.2 weight 80\n",
		" radius-server attribute message-authenticator access-request\n", "\nradius-server authorization server-source ip-address 192.0.2.2\n",
		" radius-server testuser username nac-probe password cipher ", "\nauthorization-info check-fail policy offline\n", "\nundo authentication pre-authen-access enable\n",
		" authentication event authen-server-up action re-authen\n", " undo port default vlan\n port link-type hybrid\n port hybrid untagged vlan 11\n", "прежний VLAN"}) || strings.Contains(body, "untagged vlan 10") || strings.Contains(body, "local-ip") {
		t.Errorf("V200 commands:\n%s", body)
	}
	if body = b.want(200, v200, "", v200, "server", "192.0.2.100", "ports", "GigabitEthernet0/0/25"); strings.Contains(body, "testuser") || strings.Contains(body, "\n port hybrid untagged") {
		t.Errorf("V200 commands without a fallback VLAN:\n%s", body)
	}
}

func TestNotificationSettings(t *testing.T) {
	b, _ := newPanel(t).owner()
	const path = "/settings/notifications"
	save := func(status int, text string, form ...string) {
		t.Helper()
		b.want(status, path, text, path, append([]string{"action", "save", "language", "ru", "kind", "nodes"}, form...)...)
	}
	b.want(422, path, "Сначала включите", path, "action", "test")
	save(422, "Адрес Gotify должен", "enabled", "1", "url", "ftp://x", "token", "secret-token")
	save(422, "Укажите токен", "enabled", "1", "url", "https://gotify.example.com")
	save(200, "Сохранено", "enabled", "1", "url", "https://gotify.example.com/", "token", "secret-token")
	save(200, "Сохранено", "enabled", "1", "url", "https://gotify.example.com")
	// Прежний токен нельзя отправить на другой сервер.
	save(422, "Укажите токен", "enabled", "1", "url", "https://evil.example.com")
	b.want(200, path, "Уведомления работают.", path, "action", "test")
	if _, _, body := b.get(path); strings.Contains(body, "secret-token") {
		t.Error("the token is shown")
	}
	if _, _, body := b.get("/audit"); strings.Contains(body, "secret-token") || !strings.Contains(body, "уведомления настроены") {
		t.Error("audit log")
	}
}

func TestNodesPage(t *testing.T) {
	p, ctx := newPanel(t), context.Background()
	b, _ := p.owner()
	if _, err := p.store.AddNode(ctx, store.LocalNode); err != nil {
		t.Fatal(err)
	}
	const path = "/settings/nodes"
	token := func(form ...string) string {
		t.Helper()
		body := b.want(200, path, "NAC_SERVER_URL=https://192.0.2.100:8443", path, form...)
		return regexp.MustCompile(`NAC_NODE_TOKEN=nac1\.[0-9a-f]{64}\.([0-9a-f]+)`).FindStringSubmatch(body)[1]
	}
	first := token("action", "create", "name", "second")
	if id, err := p.store.AuthenticateNode(ctx, first); err != nil || id != 2 {
		t.Fatalf("got %d, %v", id, err)
	}
	b.want(422, path, "уже есть", path, "action", "create", "name", "second")
	renewed := token("action", "token", "id", "2")
	if _, err := p.store.AuthenticateNode(ctx, first); err == nil {
		t.Error("the old token works")
	}
	b.want(404, path, "", path, "action", "delete", "id", "1") // соседний узел удалить нельзя
	b.want(200, path, "Сохранено", path, "action", "delete", "id", "2")
	if _, err := p.store.AuthenticateNode(ctx, renewed); err == nil {
		t.Error("a deleted node works")
	}
}

func TestMetrics(t *testing.T) {
	p := newPanel(t)
	if _, err := p.store.AddNode(context.Background(), `a"b`); err != nil {
		t.Fatal(err)
	}
	for header, want := range map[string]int{"": 401, "Bearer wrong": 401, "Bearer metrics-token": 200} {
		r, _ := http.NewRequest("GET", p.url+"/metrics", nil)
		r.Header.Set("Authorization", header)
		code, _, body := p.browser().do(r)
		if code != want || code == 200 && !containsAll(body, []string{"nac_devices 0\n", `nac_node_up{node="a\"b"} 0`}) {
			t.Errorf("%q: %d %s", header, code, body)
		}
	}
}

func TestExpandPorts(t *testing.T) {
	for list, want := range map[string]int{"GE1/0/1": 1, "GigabitEthernet0/0/1-24, XGigabitEthernet0/0/1": 25, "": 0, "GE1/0/5-1": 0, "GE1/0/1-101": 0, "GE1/0/1?": 0, "1/0/1": 0} {
		if got, ok := expandPorts(list); ok != (want > 0) || ok && len(got) != want {
			t.Errorf("%q: %v, %v", list, got, ok)
		}
	}
}

func containsAll(s string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func TestImportAndExport(t *testing.T) {
	b, _ := newPanel(t).owner()
	upload := func(csv string) (int, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		w, _ := mw.CreateFormFile("file", "devices.csv")
		io.WriteString(w, csv)
		mw.Close()
		r, _ := http.NewRequest("POST", b.url+"/devices/import", &buf)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		code, _, body := b.do(r)
		return code, body
	}
	// Так файл сохраняет Excel в русской локали.
	code, body := upload("\ufeffmethod;name;mac;group;note\r\ncertificate;pc-01;;staff;\"=1+1\"\r\nmac;;00-E0-FC-12-34-56;printers;\r\n")
	if code != 200 || !strings.Contains(body, "Добавлено устройств: 2") {
		t.Fatalf("%d %s", code, body)
	}
	for csv, want := range map[string]string{
		"method,name\ncertificate,pc-02\ncertificate,pc-01\n": "Строка 3: Такое имя",
		"method,name\ncertificate,pc-02\nmac,x\n":             "Строка 3: MAC-адрес",
		"method,name\ncertificate,\"pc\n":                     "Не удалось прочитать CSV",
		"name\npc-02\n":                                       "Строка 1: Не удалось",
		"":                                                    "Строка 1: Не удалось",
	} {
		if code, body := upload(csv); code != 422 || !strings.Contains(body, want) {
			t.Errorf("%q: %d, no %q", csv, code, want)
		}
	}
	_, _, got := b.get("/devices/export")
	want := "method,name,mac,group,note,enabled,expires_at\nmac,00:e0:fc:12:34:56,00:e0:fc:12:34:56,printers,,true,\ncertificate,pc-01,,staff,'=1+1,true,\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// Выгруженное можно загрузить обратно без изменений.
	b.post("/devices/1", "action", "delete")
	b.post("/devices/2", "action", "delete")
	if code, body := upload(got); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if _, _, again := b.get("/devices/export"); again != want {
		t.Errorf("round trip changed the file:\n%s", again)
	}
}

func TestRoles(t *testing.T) {
	p := newPanel(t)
	owner, _ := p.owner()
	owner.want(200, "/switches/1", "", "/switches/new", "name", "sw", "address", "192.0.2.1", "platform", "huawei-v600", "enabled", "1")
	owner.want(200, "/policies", "", "/policies/new", "name", "deny", "vlan", "deny")
	owner.want(200, "/devices/1", "", "/devices/new", "method", "mac", "mac", "00:e0:fc:12:34:56")

	pages := strings.Fields("/ /search /devices /devices/1 /devices/new /devices/import /devices/export /groups /policies /policies/1 /policies/new " +
		"/switches /switches/1 /switches/new /switches/1/setup /sessions /settings /settings/notifications /settings/nodes /history /audit /admins /profile /ca.crt")
	denied := map[store.Role]string{
		store.RoleOwner:    "",
		store.RoleAdmin:    "/admins",
		store.RoleOperator: "/policies/new /switches/new /switches/1/setup /audit /admins",
		store.RoleAuditor:  "/devices/new /devices/import /policies/new /switches/new /switches/1/setup /admins",
	}
	// Действия, которые роли недоступны, даже если отправить форму вручную.
	actions := map[store.Role][]string{
		store.RoleAdmin:    {"/admins"},
		store.RoleOperator: {"/admins", "/policies", "/policies/1", "/policies/new", "/switches/1", "/switches/new", "/settings", "/settings/notifications", "/settings/nodes"},
		store.RoleAuditor: {"/admins", "/policies", "/policies/1", "/policies/new", "/switches/1", "/switches/new", "/settings", "/settings/notifications", "/settings/nodes", "/sessions", "/switches/1/setup",
			"/devices/1", "/devices/new", "/devices/import", "/groups"},
	}
	for role, no := range denied {
		b := owner
		if role != store.RoleOwner {
			body := owner.want(200, "/admins", "Временный пароль", "/admins", "action", "create", "login", string(role), "role", string(role))
			temporary := secretRe.FindStringSubmatch(body)[1]
			b = p.browser()
			b.want(200, "/verify", "", "/login", "login", string(role), "password", temporary)
			b.enroll()
			if _, at, _ := b.get("/devices"); at != "/profile" {
				t.Fatalf("temporary password opened %s", at)
			}
			b.want(200, "/profile", "Сохранено", "/profile", "action", "password", "current", temporary, "password", password, "repeat", password)
		}
		for _, path := range pages {
			want := 200
			if strings.Contains(" "+no+" ", " "+path+" ") {
				want = 403
			}
			if code, at, body := b.get(path); code != want || at != path {
				t.Errorf("%s: GET %s: got %d at %s, want %d\n%.2000s", role, path, code, at, want, body)
			}
		}
		for _, path := range actions[role] {
			if code, _, _ := b.post(path, "action", "delete"); code != 403 {
				t.Errorf("%s: POST %s: got %d", role, path, code)
			}
		}
	}

	// Сброс и отключение действуют сразу.
	operator := p.browser()
	operator.want(200, "/verify", "", "/login", "login", "operator", "password", password)
	list, _ := p.store.Admins(context.Background())
	for _, a := range list {
		if a.Login == "operator" {
			owner.want(200, "/admins", "Сохранено", "/admins", "action", "update", "id", strconv.FormatInt(a.ID, 10), "role", "operator")
		}
	}
	if _, at, _ := operator.get("/"); at != "/login" {
		t.Errorf("disabled administrator is at %s", at)
	}
	operator.want(422, "/login", "Неверный логин", "/login", "login", "operator", "password", password)
	owner.want(422, "/admins", "Свою учётную запись", "/admins", "action", "delete", "id", "1")
}

func TestLanguage(t *testing.T) {
	b, _ := newPanel(t).owner()
	b.want(200, "/profile", "Saved.", "/profile", "action", "language", "language", "en")
	if _, _, body := b.get("/devices"); !strings.Contains(body, "Devices") || strings.Contains(body, "Устройства") {
		t.Error("language did not change")
	}
}

func TestHealth(t *testing.T) {
	p := newPanel(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		if code, _, body := p.browser().get(path); code != 200 || body != "ok\n" {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
}

func TestChartScale(t *testing.T) {
	for top, want := range map[int]int{0: 2, 1: 2, 3: 4, 5: 10, 10: 10, 11: 20, 39: 40, 101: 200} {
		o := overviewPage{Overview: store.Overview{Hours: []store.HourCount{{Accepted: top}, {}}}}
		if got := o.Peak(); got != want {
			t.Errorf("%d: got %d, want %d", top, got, want)
		}
	}
	b := overviewPage{Overview: store.Overview{Hours: []store.HourCount{{Accepted: 5, Observed: 2, Denied: 3}}}}.Bars()[0]
	if b.AcceptedY != 50 || b.ObservedY != 30 || b.DeniedY != 0 {
		t.Errorf("wrong stack: %+v", b)
	}
}
