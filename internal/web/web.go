// Package web отдаёт панель администратора.
//
// Страницы собираются на сервере. HTMX только подменяет содержимое без полной перезагрузки, поэтому панель
// работает и без JavaScript. Каждая форма отправляется на адрес своей страницы, действие указывает кнопка.
package web

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

//go:embed static templates enroll switchconf
var files embed.FS

const (
	sessionCookie  = "__Host-nac"
	languageCookie = "__Host-nac-lang"

	maxForm   = 1 << 20
	maxImport = 5 << 20
)

type server struct {
	store    *store.Store
	ca       *pki.Authority
	texts    i18n.Catalog
	version  string
	location *time.Location
	address  string // IP-адрес сервера для команд коммутатора, если известен
	pages    map[string]*template.Template
}

// Право, которое нужно для страницы.
type permission int

const (
	guest   permission = iota // вход не нужен
	pending                   // пароль верный, код ещё не введён
	view                      // любой вошедший
	devices                   // управлять устройствами
	audit                     // читать журнал действий
	config                    // менять настройки сети
	admins                    // управлять администраторами
)

func allowed(role store.Role, p permission) bool {
	switch p {
	case guest, pending, view:
		return true
	case devices:
		return role != store.RoleAuditor
	case audit:
		return role != store.RoleOperator
	case config:
		return role == store.RoleOwner || role == store.RoleAdmin
	case admins:
		return role == store.RoleOwner
	}
	return false
}

type Config struct {
	Version      string
	Timezone     string   // в этом поясе показывается время
	Names        []string // имена и адреса сервера
	MetricsToken string   // пусто: показатели Prometheus выключены
}

// New собирает панель.
func New(st *store.Store, ca *pki.Authority, cfg Config) (http.Handler, error) {
	texts, err := i18n.Load()
	if err != nil {
		return nil, err
	}
	location, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		return nil, err
	}
	s := &server{store: st, ca: ca, texts: texts, version: cfg.Version, location: location}
	for _, name := range cfg.Names {
		if ip, err := netip.ParseAddr(name); err == nil && !ip.IsLoopback() {
			s.address = name
			break
		}
	}
	if s.pages, err = parsePages(); err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", cached(http.FileServerFS(files)))
	// healthz: процесс жив. readyz: готов работать, то есть база отвечает.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics(cfg.MetricsToken))

	for _, route := range []struct {
		path      string
		get, post permission
		handle    func(*request) error
	}{
		{"/setup", guest, guest, s.setup},
		{"/login", guest, guest, s.login},
		{"/verify", pending, pending, s.verify},
		{"/logout", -1, view, s.logout},
		{"/{$}", view, -1, s.overview},
		{"/search", view, -1, s.search},
		{"/devices", view, -1, s.deviceList},
		{"/devices/new", devices, devices, s.deviceNew},
		{"/devices/import", devices, devices, s.deviceImport},
		{"/devices/export", view, -1, s.deviceExport},
		{"/devices/{id}", view, devices, s.device},
		{"/groups", view, devices, s.groups},
		{"/policies", view, config, s.policies},
		{"/policies/new", config, config, s.policyNew},
		{"/policies/{id}", view, config, s.policy},
		{"/switches", view, -1, s.switches},
		{"/switches/new", config, config, s.switchNew},
		{"/switches/{id}", view, config, s.networkSwitch},
		{"/switches/{id}/setup", config, config, s.switchSetup},
		{"/sessions", view, devices, s.sessions},
		{"/settings", view, config, s.settings},
		{"/settings/notifications", view, config, s.notifications},
		{"/settings/nodes", view, config, s.nodes},
		{"/history", view, -1, s.history},
		{"/audit", audit, -1, s.audit},
		{"/admins", admins, admins, s.admins},
		{"/profile", view, view, s.profile},
		{"/ca.crt", view, -1, s.caCertificate},
	} {
		if route.get >= 0 {
			mux.HandleFunc("GET "+route.path, s.wrap(route.get, route.handle))
		}
		if route.post >= 0 {
			mux.HandleFunc("POST "+route.path, s.wrap(route.post, route.handle))
		}
	}
	mux.HandleFunc("/", s.wrap(view, func(*request) error { return store.ErrNotFound }))
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux)), nil
}

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		slog.Error("database check failed", "err", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, "ok\n")
}

// request хранит всё, что нужно обработчику одной страницы.
type request struct {
	*http.Request
	w       http.ResponseWriter
	s       *server
	session *store.Session // nil: не вошёл
	lang    string
	address netip.Addr
}

func (r *request) actor() store.Actor {
	return store.Actor{ID: r.session.Admin.ID, Login: r.session.Admin.Login, Address: r.address}
}

func (r *request) post() bool { return r.Method == http.MethodPost }

func (r *request) redirect(path string) error {
	http.Redirect(r.w, r.Request, path, http.StatusSeeOther)
	return nil
}

func (r *request) id() (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

// number читает число из формы. Пустое или неверное значение даёт ноль, то есть «не выбрано».
func (r *request) number(name string) int64 {
	n, _ := strconv.ParseInt(r.FormValue(name), 10, 64)
	return n
}

// background отмечает автоматическое обновление страницы: оно не должно продлевать сессию.
func (r *request) background() bool { return r.Header.Get("X-Auto-Refresh") != "" }

func (s *server) wrap(need permission, handle func(*request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, hr *http.Request) {
		limit := int64(maxForm)
		if hr.URL.Path == "/devices/import" {
			limit = maxImport
		}
		hr.Body = http.MaxBytesReader(w, hr.Body, limit)
		r := &request{Request: hr, w: w, s: s, lang: i18n.Match(hr.Header.Get("Accept-Language"))}
		if c, err := hr.Cookie(languageCookie); err == nil && i18n.Known(c.Value) {
			r.lang = c.Value
		}
		if host, _, err := net.SplitHostPort(hr.RemoteAddr); err == nil {
			r.address, _ = netip.ParseAddr(host)
			r.address = r.address.Unmap().WithZone("")
		}
		if err := s.serve(r, need, handle); err != nil {
			s.fail(r, err)
		}
	}
}

func (s *server) serve(r *request, need permission, handle func(*request) error) error {
	if c, err := r.Cookie(sessionCookie); err == nil {
		r.session, err = s.store.Session(r.Context(), c.Value, !r.background())
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	if r.session != nil && r.session.Admin.Language != "" {
		r.lang = r.session.Admin.Language
	}
	switch {
	case need == guest:
	case r.session == nil:
		if r.background() {
			r.w.Header().Set("HX-Redirect", "/login")
			return nil
		}
		return r.redirect("/login")
	case need == pending && r.session.Verified:
		return r.redirect("/")
	case need != pending && !r.session.Verified:
		return r.redirect("/verify")
	case need != pending && r.session.Admin.MustChangePassword && r.URL.Path != "/profile" && r.URL.Path != "/logout":
		return r.redirect("/profile")
	case !allowed(r.session.Admin.Role, need):
		return errForbidden
	}
	if r.post() {
		if err := r.ParseMultipartForm(maxImport); err != nil && !errors.Is(err, http.ErrNotMultipart) {
			return errBadRequest
		}
	}
	return handle(r)
}

var (
	errForbidden  = errors.New("forbidden")
	errBadRequest = errors.New("bad request")
)

func (s *server) fail(r *request, err error) {
	status, text := http.StatusInternalServerError, "error.internal"
	switch {
	case errors.Is(err, store.ErrNotFound):
		status, text = http.StatusNotFound, "error.not_found"
	case errors.Is(err, errForbidden):
		status, text = http.StatusForbidden, "error.forbidden"
	case errors.Is(err, errBadRequest):
		status, text = http.StatusBadRequest, "error.bad_request"
	default:
		slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	}
	if err := r.renderStatus(status, "message", "page.error", text); err != nil {
		slog.Error("render failed", "err", err)
		http.Error(r.w, "internal error", http.StatusInternalServerError)
	}
}

// ---------- Страницы ----------

// page передаётся в шаблон.
type page struct {
	r     *request
	Title string // ключ текста
	Error string // готовый текст ошибки
	Saved bool
	Data  any
}

func (p page) Lang() string        { return p.r.lang }
func (p page) Languages() []string { return i18n.Languages }
func (p page) Version() string     { return p.r.s.version }
func (p page) Path() string        { return p.r.URL.Path }

// Admin возвращает вошедшего администратора или nil.
func (p page) Admin() *store.Admin {
	if p.r.session == nil || !p.r.session.Verified {
		return nil
	}
	return &p.r.session.Admin
}

func (p page) can(need permission) bool {
	a := p.Admin()
	return a != nil && !a.MustChangePassword && allowed(a.Role, need)
}
func (p page) CanView() bool    { return p.can(view) }
func (p page) CanDevices() bool { return p.can(devices) }
func (p page) CanConfig() bool  { return p.can(config) }
func (p page) CanAudit() bool   { return p.can(audit) }
func (p page) CanAdmins() bool  { return p.can(admins) }

// T возвращает текст интерфейса.
func (p page) T(key string, args ...any) (string, error) {
	text, err := p.r.s.texts.T(p.r.lang, key)
	if err == nil && len(args) > 0 {
		text = fmt.Sprintf(text, args...)
	}
	return text, err
}

// Code переводит код из базы. Код, которого панель ещё не знает, показывает как есть.
func (p page) Code(prefix string, code any) string {
	if text, err := p.r.s.texts.T(p.r.lang, prefix+fmt.Sprint(code)); err == nil {
		return text
	}
	return fmt.Sprint(code)
}

func (p page) Time(t time.Time) string { return p.format(t, " 15:04") }
func (p page) Date(t time.Time) string { return p.format(t, "") }

func (p page) format(t time.Time, clock string) string {
	date := "2006-01-02"
	if p.r.lang == "ru" {
		date = "02.01.2006"
	}
	return t.In(p.r.s.location).Format(date + clock)
}

// Clock показывает час на графике.
func (p page) Clock(t time.Time) string { return t.In(p.r.s.location).Format("15:04") }

// Past сообщает, что срок уже прошёл. Без срока он не проходит никогда.
func (p page) Past(t *time.Time) bool { return t != nil && t.Before(time.Now()) }

func (p page) Add(a, b int) int { return a + b }

// Help подсказывает, что делать с таким решением. Для незнакомых кодов подсказки нет.
func (p page) Help(reason string) string {
	text, _ := p.r.s.texts.T(p.r.lang, "help."+reason)
	return text
}

// Bytes показывает объём данных.
func (p page) Bytes(n int64) (string, error) {
	units := []string{"unit.b", "unit.kb", "unit.mb", "unit.gb", "unit.tb"}
	v, i := float64(n), 0
	for ; v >= 1024 && i < len(units)-1; i++ {
		v /= 1024
	}
	unit, err := p.T(units[i])
	if v >= 10 || i == 0 {
		return fmt.Sprintf("%.0f %s", v, unit), err
	}
	return fmt.Sprintf("%.1f %s", v, unit), err
}

// Result объясняет, чем закончился запрос на отключение.
func (p page) Result(result string) string {
	kind, code, _ := strings.Cut(result, " ")
	text := p.Code("disconnect_result.", kind)
	if code != "" {
		text += " (" + code + ")"
	}
	return text
}

// Alert возвращает текст уведомления.
func (p page) Alert(name string, count int) string {
	text, err := p.r.s.texts.Alert(p.r.lang, name, count)
	if err != nil {
		return name
	}
	return text
}

// Seconds показывает точное время для историй.
func (p page) Seconds(t time.Time) string { return p.format(t, " 15:04:05") }

// Parent возвращает раздел, которому принадлежит страница. Для самих разделов и главной его нет.
func (p page) Parent() (*navLink, error) {
	section, rest, _ := strings.Cut(strings.TrimPrefix(p.Path(), "/"), "/")
	key, ok := map[string]string{"devices": "page.devices", "policies": "page.policies", "switches": "page.switches"}[section]
	if !ok || rest == "" || !p.CanView() {
		return nil, nil
	}
	text, err := p.T(key)
	return &navLink{Path: "/" + section, Text: text}, err
}

// Health показывает в шапке, сколько узлов RADIUS на связи. Из-за него страница не должна ломаться.
func (p page) Health() *health {
	nodes, err := p.r.s.store.Nodes(p.r.Context())
	if err != nil {
		slog.Error("node state is unavailable", "err", err)
		return nil
	}
	var h health
	for _, n := range nodes {
		if n.Enabled {
			h.Total++
			if n.Online {
				h.Online++
			}
		}
	}
	return &h
}

type health struct{ Online, Total int }

func (h health) OK() bool { return h.Total > 0 && h.Online == h.Total }

type navLink struct {
	Path, Text, Icon string
	Current          bool
}

// refresher описывает блок страницы, который обновляется сам.
type refresher struct {
	ID, URL string
	Seconds int
}

// listData передаёт общей таблице её строки вместе со страницей.
type listData struct {
	page
	List any
}

var functions = template.FuncMap{
	"link": func(p page, path, key, icon string) (navLink, error) {
		text, err := p.T(key)
		// Разделы внутри /settings стоят в меню отдельно.
		current := p.Path() == path || path != "/" && path != "/settings" && strings.HasPrefix(p.Path(), path+"/")
		return navLink{path, text, icon, current}, err
	},
	"refresh": func(id, url string, seconds int) refresher { return refresher{id, url, seconds} },
	"icon":    icon,
	"list": func(p, list any) (listData, error) {
		switch p := p.(type) {
		case page:
			return listData{p, list}, nil
		case listData: // таблица внутри таблицы
			return listData{p.page, list}, nil
		}
		return listData{}, fmt.Errorf("list: unexpected %T", p)
	},
	"alertKinds": func() []string { return store.AlertKinds },
	"platforms":  func() []string { return store.Platforms },
	"results":    func() []string { return []string{"accepted", "denied", "observed"} },
}

func parsePages() (map[string]*template.Template, error) {
	names, err := files.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, f := range names {
		if f.Name() == "layout.html" {
			continue
		}
		t, err := template.New("").Funcs(functions).ParseFS(files, "templates/layout.html", "templates/"+f.Name())
		if err != nil {
			return nil, err
		}
		pages[f.Name()[:len(f.Name())-len(".html")]] = t
	}
	return pages, nil
}

func (r *request) render(name, title string, data any) error {
	return r.renderStatus(http.StatusOK, name, title, data)
}

func (r *request) renderStatus(status int, name, title string, data any) error {
	return r.write(status, name, page{r: r, Title: title, Data: data, Saved: r.URL.Query().Has("saved")})
}

// invalid показывает ту же страницу с ошибкой. Остальные ошибки возвращает дальше.
func (r *request) invalid(err error, name, title string, data any) error {
	p := page{r: r, Title: title, Data: data}
	var ue store.UserError
	var ie store.ImportError
	var textErr error
	switch {
	case errors.As(err, &ie):
		reason, err := p.T("error." + string(ie.Err))
		if err != nil {
			return err
		}
		p.Error, textErr = p.T("error.import_line", ie.Line, reason)
	case errors.As(err, &ue):
		p.Error, textErr = p.T("error." + string(ue))
	default:
		return err
	}
	if textErr != nil {
		return textErr
	}
	return r.write(http.StatusUnprocessableEntity, name, p)
}

func (r *request) write(status int, name string, p page) error {
	var buf bytes.Buffer
	if err := r.s.pages[name].ExecuteTemplate(&buf, "layout.html", p); err != nil {
		return err
	}
	r.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	r.w.WriteHeader(status)
	buf.WriteTo(r.w)
	return nil
}

func (r *request) download(name, contentType string, body []byte) error {
	r.w.Header().Set("Content-Type", contentType)
	r.w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	_, err := r.w.Write(body)
	return err
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "+
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// cached разрешает хранить файлы панели. Адреса содержат версию, поэтому после обновления они меняются.
func cached(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}
