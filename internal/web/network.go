package web

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/dynauth"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

func (s *server) overview(r *request) error {
	data, err := s.store.Overview(r.Context())
	if err != nil {
		return err
	}
	settings, err := s.store.Settings(r.Context())
	if err != nil {
		return err
	}
	return r.render("overview", "page.overview", overviewPage{data, settings, time.Now()})
}

type overviewPage struct {
	store.Overview
	Settings store.Settings
	Now      time.Time
}

// bar описывает столбец графика. Высоты в процентах, отсчёт сверху, как в SVG.
type bar struct {
	store.HourCount
	AcceptedY, AcceptedH, ObservedY, ObservedH, DeniedY, DeniedH float64
	Labeled                                                      bool // под столбцом подписан час
}

// Peak возвращает верх шкалы: круглое число не меньше самого высокого столбца.
func (o overviewPage) Peak() int {
	top := 0
	for _, h := range o.Hours {
		top = max(top, h.Total())
	}
	for step := 1; ; step *= 10 {
		for _, n := range []int{2, 4, 10} {
			if n*step >= top {
				return n * step
			}
		}
	}
}

func (o overviewPage) Middle() int { return o.Peak() / 2 }

func (o overviewPage) Bars() []bar {
	peak := float64(o.Peak())
	out := make([]bar, len(o.Hours))
	for i, h := range o.Hours {
		b := bar{HourCount: h, Labeled: (len(o.Hours)-1-i)%6 == 0}
		b.AcceptedH, b.ObservedH, b.DeniedH = float64(h.Accepted)/peak*100, float64(h.Observed)/peak*100, float64(h.Denied)/peak*100
		b.AcceptedY = 100 - b.AcceptedH
		b.ObservedY = b.AcceptedY - b.ObservedH
		b.DeniedY = b.ObservedY - b.DeniedH
		out[i] = b
	}
	return out
}

// ---------- Поиск ----------

// search отвечает на вопрос «что с этим устройством»: показывает его карточку, сеанс и последние входы.
func (s *server) search(r *request) error {
	const limit = 10
	var data struct {
		Query    string
		MAC      string // запрос целиком похож на MAC-адрес
		Devices  []store.Device
		Total    int
		Sessions []store.ActiveSession
		Events   []store.HistoryEvent
		Now      time.Time
	}
	data.Query, data.Now = strings.TrimSpace(r.FormValue("q")), time.Now()
	if data.Query == "" {
		return r.render("search", "page.search", data)
	}
	data.MAC = parseMAC(data.Query)
	var err error
	if data.Devices, data.Total, err = s.store.Devices(r.Context(), store.DeviceFilter{Search: data.Query}); err != nil {
		return err
	}
	if data.Sessions, _, err = s.store.DeviceSessions(r.Context(), store.SessionFilter{Search: data.Query}); err != nil {
		return err
	}
	if data.Events, _, err = s.store.History(r.Context(), store.HistoryFilter{Search: data.Query}); err != nil {
		return err
	}
	data.Devices = data.Devices[:min(limit, len(data.Devices))]
	data.Sessions = data.Sessions[:min(limit, len(data.Sessions))]
	data.Events = data.Events[:min(limit, len(data.Events))]
	return r.render("search", "page.search", data)
}

// parseMAC понимает любые разделители: их по-разному пишут коммутаторы и наклейки.
func parseMAC(v string) string {
	b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "", ".", "").Replace(v))
	if err != nil || len(b) != 6 {
		return ""
	}
	return net.HardwareAddr(b).String()
}

// ---------- Устройства ----------

func (s *server) deviceList(r *request) error {
	f := store.DeviceFilter{Search: r.FormValue("q"), GroupID: r.number("group"), Page: int(min(max(r.number("page"), 1), 1_000_000))}
	list, total, err := s.store.Devices(r.Context(), f)
	if err != nil {
		return err
	}
	groups, err := s.store.Groups(r.Context())
	if err != nil {
		return err
	}
	link := func(page int) string {
		return "/devices?" + url.Values{"q": {f.Search}, "group": {strconv.FormatInt(f.GroupID, 10)}, "page": {strconv.Itoa(page)}}.Encode()
	}
	data := struct {
		Filter     store.DeviceFilter
		Devices    []store.Device
		Groups     []store.Group
		Total      int
		Prev, Next string
		Now        time.Time
	}{Filter: f, Devices: list, Groups: groups, Total: total, Now: time.Now()}
	if f.Page > 1 {
		data.Prev = link(f.Page - 1)
	}
	if f.Page*store.PageSize < total {
		data.Next = link(f.Page + 1)
	}
	return r.render("devices", "page.devices", data)
}

const localTime = "2006-01-02T15:04"

type devicePage struct {
	Device  store.Device
	Expires string // значение поля datetime-local
	Groups  []store.Group
	Session *store.ActiveSession // nil: не в сети
	Events  []store.HistoryEvent
	Now     time.Time
}

func (s *server) devicePage(r *request, d store.Device) (devicePage, error) {
	out := devicePage{Device: d, Now: time.Now()}
	if d.ExpiresAt != nil {
		out.Expires = d.ExpiresAt.In(s.location).Format(localTime)
	}
	var err error
	if out.Groups, err = s.store.Groups(r.Context()); err != nil || d.ID == 0 {
		return out, err
	}
	sessions, _, err := s.store.DeviceSessions(r.Context(), store.SessionFilter{DeviceID: d.ID})
	if err != nil {
		return out, err
	}
	if len(sessions) > 0 {
		out.Session = &sessions[0]
	}
	out.Events, err = s.store.DeviceHistory(r.Context(), d.ID, 10)
	return out, err
}

func (s *server) deviceForm(r *request) (store.Device, error) {
	d := store.Device{
		Method: r.FormValue("method"), Name: strings.TrimSpace(r.FormValue("name")), MAC: strings.TrimSpace(r.FormValue("mac")),
		GroupID: r.number("group"), Note: strings.TrimSpace(r.FormValue("note")), Enabled: r.FormValue("enabled") != "",
	}
	if v := r.FormValue("expires"); v != "" {
		t, err := time.ParseInLocation(localTime, v, s.location)
		if err != nil {
			return d, store.UserError("invalid")
		}
		d.ExpiresAt = &t
	}
	return d, nil
}

func (s *server) deviceNew(r *request) error {
	d, err := s.deviceForm(r)
	var id int64
	if r.post() && err == nil {
		if id, err = s.store.CreateDevice(r.Context(), r.actor(), d); err == nil {
			return r.redirect("/devices/" + strconv.FormatInt(id, 10) + "?saved")
		}
	}
	if !r.post() {
		d.Enabled = true
		if d.Method != access.MethodMAC {
			d.Method = access.MethodCertificate
		}
	}
	data, dataErr := s.devicePage(r, d)
	if dataErr != nil {
		return dataErr
	}
	if r.post() {
		return r.invalid(err, "device", "page.device_new", data)
	}
	return r.render("device", "page.device_new", data)
}

func (s *server) device(r *request) error {
	id, err := r.id()
	if err != nil {
		return err
	}
	d, err := s.store.Device(r.Context(), id)
	if err != nil {
		return err
	}
	if !r.post() {
		data, err := s.devicePage(r, d)
		if err != nil {
			return err
		}
		return r.render("device", "page.device", data)
	}
	switch r.FormValue("action") {
	case "save":
		var form store.Device
		form, err = s.deviceForm(r)
		// Эти поля форма не меняет.
		form.ID, form.Method, form.CertExpires = d.ID, d.Method, d.CertExpires
		if d.Method == access.MethodCertificate {
			form.Name = d.Name
		}
		d = form
		if err == nil {
			if err = s.store.UpdateDevice(r.Context(), r.actor(), d); err == nil {
				return r.redirect(r.URL.Path + "?saved")
			}
		}
	case "certificate":
		var archive []byte
		if archive, err = s.enrollmentArchive(r, d, r.FormValue("password")); err == nil {
			return r.download("nac-"+d.Name+".zip", "application/zip", archive)
		}
	case "delete":
		if err = s.store.DeleteDevice(r.Context(), r.actor(), id); err == nil {
			return r.redirect("/devices")
		}
	default:
		return errBadRequest
	}
	data, dataErr := s.devicePage(r, d)
	if dataErr != nil {
		return dataErr
	}
	return r.invalid(err, "device", "page.device", data)
}

func (s *server) deviceImport(r *request) error {
	if !r.post() {
		return r.render("import", "page.import", 0)
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		return r.invalid(store.UserError("csv_format"), "import", "page.import", 0)
	}
	defer file.Close()
	count, err := s.store.ImportDevices(r.Context(), r.actor(), file)
	if err != nil {
		return r.invalid(err, "import", "page.import", 0)
	}
	return r.render("import", "page.import", count)
}

func (s *server) deviceExport(r *request) error {
	var buf bytes.Buffer
	if err := s.store.ExportDevices(r.Context(), &buf); err != nil {
		return err
	}
	return r.download("nac-devices.csv", "text/csv; charset=utf-8", buf.Bytes())
}

func (s *server) caCertificate(r *request) error {
	return r.download("nac-ca.crt", "application/x-x509-ca-cert", pki.PEM(s.ca.Root.Cert))
}

// ---------- Группы и настройки ----------

func (s *server) groups(r *request) error {
	var err error
	if r.post() {
		switch r.FormValue("action") {
		case "create":
			err = s.store.AddGroup(r.Context(), r.actor(), strings.TrimSpace(r.FormValue("name")))
		case "delete":
			err = s.store.DeleteGroup(r.Context(), r.actor(), r.number("id"))
		default:
			return errBadRequest
		}
		if err == nil {
			return r.redirect("/groups")
		}
	}
	list, listErr := s.store.Groups(r.Context())
	if listErr != nil {
		return listErr
	}
	if err != nil {
		return r.invalid(err, "groups", "page.groups", list)
	}
	return r.render("groups", "page.groups", list)
}

func (s *server) settings(r *request) error {
	var err error
	if r.post() {
		switch r.FormValue("action") {
		case "vlan-create":
			err = s.store.AddVLAN(r.Context(), r.actor(), store.VLAN{ID: int(r.number("id")), Name: strings.TrimSpace(r.FormValue("name"))})
		case "vlan-delete":
			err = s.store.DeleteVLAN(r.Context(), r.actor(), int(r.number("id")))
		case "save":
			err = s.store.UpdateSettings(r.Context(), r.actor(),
				store.Settings{QuarantineVLAN: int(r.number("quarantine")), ObserveVLAN: int(r.number("observe")),
					AutoDisconnect: r.FormValue("auto_disconnect") != ""})
		default:
			return errBadRequest
		}
		if err == nil {
			return r.redirect("/settings?saved")
		}
	}
	var data struct {
		VLANs       []store.VLAN
		Settings    store.Settings
		Fingerprint string
	}
	data.Fingerprint = s.ca.Fingerprint()
	var loadErr error
	if data.VLANs, loadErr = s.store.VLANs(r.Context()); loadErr != nil {
		return loadErr
	}
	if data.Settings, loadErr = s.store.Settings(r.Context()); loadErr != nil {
		return loadErr
	}
	if err != nil {
		return r.invalid(err, "settings", "page.settings", data)
	}
	return r.render("settings", "page.settings", data)
}

// ---------- Политики ----------

func (s *server) policies(r *request) error {
	if r.post() {
		if err := s.store.MovePolicy(r.Context(), r.actor(), r.number("id"), r.FormValue("action") == "up"); err != nil {
			return err
		}
		return r.redirect("/policies")
	}
	list, err := s.store.Policies(r.Context())
	if err != nil {
		return err
	}
	settings, err := s.store.Settings(r.Context())
	if err != nil {
		return err
	}
	return r.render("policies", "page.policies", struct {
		List     []store.Policy
		Settings store.Settings
	}{list, settings})
}

type policyPage struct {
	Policy   store.Policy
	Groups   []store.Group
	Switches []store.Switch
	VLANs    []store.VLAN
	Weekdays []weekday
}

type weekday struct {
	Number  int
	Checked bool
}

func (s *server) policyPage(r *request, p store.Policy) (out policyPage, err error) {
	out.Policy = p
	checked := map[int]bool{}
	for _, d := range p.Weekdays {
		checked[d] = true
	}
	for d := 1; d <= 7; d++ {
		out.Weekdays = append(out.Weekdays, weekday{d, checked[d]})
	}
	if out.Groups, err = s.store.Groups(r.Context()); err != nil {
		return out, err
	}
	if out.Switches, err = s.store.Switches(r.Context()); err != nil {
		return out, err
	}
	out.VLANs, err = s.store.VLANs(r.Context())
	return out, err
}

func policyForm(r *request) (store.Policy, error) {
	p := store.Policy{
		Name: strings.TrimSpace(r.FormValue("name")), Enabled: r.FormValue("enabled") != "", GroupID: r.number("group"), SwitchID: r.number("switch"),
		Port: strings.TrimSpace(r.FormValue("port")), From: r.FormValue("from"), To: r.FormValue("to"),
	}
	for _, v := range r.Form["weekday"] {
		if d, err := strconv.Atoi(v); err == nil {
			p.Weekdays = append(p.Weekdays, d)
		}
	}
	// Отказ выбирают явно, чтобы забытое поле не превратилось в запрет.
	vlan := r.FormValue("vlan")
	if vlan == "deny" {
		return p, nil
	}
	n, err := strconv.Atoi(vlan)
	if err != nil || n < 1 {
		return p, store.UserError("vlan_choice")
	}
	p.VLAN = n
	return p, nil
}

func (s *server) policyNew(r *request) error {
	p := store.Policy{Enabled: true}
	var err error
	if r.post() {
		if p, err = policyForm(r); err == nil {
			if err = s.store.CreatePolicy(r.Context(), r.actor(), p); err == nil {
				return r.redirect("/policies")
			}
		}
	}
	data, dataErr := s.policyPage(r, p)
	if dataErr != nil {
		return dataErr
	}
	if err != nil {
		return r.invalid(err, "policy", "page.policy_new", data)
	}
	return r.render("policy", "page.policy_new", data)
}

func (s *server) policy(r *request) error {
	id, err := r.id()
	if err != nil {
		return err
	}
	p, err := s.store.Policy(r.Context(), id)
	if err != nil {
		return err
	}
	if r.post() {
		switch r.FormValue("action") {
		case "save":
			if p, err = policyForm(r); err == nil {
				p.ID = id
				err = s.store.UpdatePolicy(r.Context(), r.actor(), p)
			}
			p.ID = id
		case "delete":
			err = s.store.DeletePolicy(r.Context(), r.actor(), id)
		default:
			return errBadRequest
		}
		if err == nil {
			return r.redirect("/policies")
		}
	}
	data, dataErr := s.policyPage(r, p)
	if dataErr != nil {
		return dataErr
	}
	if err != nil {
		return r.invalid(err, "policy", "page.policy", data)
	}
	return r.render("policy", "page.policy", data)
}

// ---------- Коммутаторы ----------

func (s *server) switches(r *request) error {
	list, err := s.store.Switches(r.Context())
	if err != nil {
		return err
	}
	return r.render("switches", "page.switches", list)
}

type switchPage struct {
	Switch  store.Switch
	Address string
	Secret  string // показан по запросу

	Disconnects []store.DisconnectRecord
}

func switchForm(r *request) (store.Switch, error) {
	sw := store.Switch{Name: strings.TrimSpace(r.FormValue("name")), Enabled: r.FormValue("enabled") != "",
		RequireMessageAuthenticator: r.FormValue("authenticator") != "", Platform: r.FormValue("platform")}
	var err error
	if sw.Address, err = netip.ParseAddr(strings.TrimSpace(r.FormValue("address"))); err != nil {
		return sw, store.UserError("address")
	}
	return sw, nil
}

func (s *server) switchNew(r *request) error {
	data := switchPage{Switch: store.Switch{Enabled: true, RequireMessageAuthenticator: true}, Address: r.FormValue("address")}
	if !r.post() {
		return r.render("switch", "page.switch_new", data)
	}
	var err error
	if data.Switch, err = switchForm(r); err == nil {
		var id int64
		if id, err = s.store.CreateSwitch(r.Context(), r.actor(), data.Switch, r.FormValue("secret")); err == nil {
			return r.redirect("/switches/" + strconv.FormatInt(id, 10) + "?saved")
		}
	}
	return r.invalid(err, "switch", "page.switch_new", data)
}

func (s *server) networkSwitch(r *request) error {
	id, err := r.id()
	if err != nil {
		return err
	}
	sw, err := s.store.Switch(r.Context(), id)
	if err != nil {
		return err
	}
	data := switchPage{Switch: sw, Address: sw.Address.String()}
	if data.Disconnects, err = s.store.Disconnects(r.Context(), id, 10); err != nil {
		return err
	}
	if !r.post() {
		return r.render("switch", "page.switch", data)
	}
	switch r.FormValue("action") {
	case "save":
		data.Address = r.FormValue("address")
		data.Switch, err = switchForm(r)
		data.Switch.ID, data.Switch.LastSeen = id, sw.LastSeen
		if err == nil {
			if err = s.store.UpdateSwitch(r.Context(), r.actor(), data.Switch, r.FormValue("secret")); err == nil {
				return r.redirect(r.URL.Path + "?saved")
			}
		}
	case "reveal":
		if data.Secret, err = s.store.RevealSwitchSecret(r.Context(), r.actor(), id); err == nil {
			return r.render("switch", "page.switch", data)
		}
	case "delete":
		if err = s.store.DeleteSwitch(r.Context(), r.actor(), id); err == nil {
			return r.redirect("/switches")
		}
	default:
		return errBadRequest
	}
	return r.invalid(err, "switch", "page.switch", data)
}

// ---------- Сеансы, история и журнал ----------

func (s *server) sessions(r *request) error {
	if r.post() {
		kind := r.FormValue("action")
		if kind != dynauth.KindDisconnect && kind != dynauth.KindBounce {
			return errBadRequest
		}
		err := s.store.RequestDisconnect(r.Context(), r.actor(), r.number("id"), kind)
		if err == nil {
			return r.redirect("/sessions?saved")
		}
		data, dataErr := s.sessionsPage(r, store.SessionFilter{})
		if dataErr != nil {
			return dataErr
		}
		return r.invalid(err, "sessions", "page.sessions", data)
	}
	data, err := s.sessionsPage(r, store.SessionFilter{Search: r.FormValue("q"), Ended: r.FormValue("ended") != "", Before: r.number("before")})
	if err != nil {
		return err
	}
	return r.render("sessions", "page.sessions", data)
}

type sessionsPage struct {
	Filter        store.SessionFilter
	Sessions      []store.ActiveSession
	Disconnects   []store.DisconnectRecord
	Refresh, Next string
}

func (s *server) sessionsPage(r *request, f store.SessionFilter) (sessionsPage, error) {
	out := sessionsPage{Filter: f}
	var more bool
	var err error
	if out.Sessions, more, err = s.store.DeviceSessions(r.Context(), f); err != nil {
		return out, err
	}
	query := url.Values{"q": {f.Search}}
	if f.Ended {
		query.Set("ended", "1")
	}
	if f.Before == 0 && !f.Ended {
		out.Refresh = "/sessions?" + query.Encode()
	}
	if more {
		query.Set("before", strconv.FormatInt(out.Sessions[len(out.Sessions)-1].ID, 10))
		out.Next = "/sessions?" + query.Encode()
	}
	out.Disconnects, err = s.store.Disconnects(r.Context(), 0, 10)
	return out, err
}

func (s *server) history(r *request) error {
	f := store.HistoryFilter{Search: r.FormValue("q"), Result: r.FormValue("result"), Before: r.number("before")}
	switch f.Result {
	case "", "accepted", "denied", "observed":
	default:
		return errBadRequest
	}
	list, more, err := s.store.History(r.Context(), f)
	if err != nil {
		return err
	}
	query := url.Values{"q": {f.Search}, "result": {f.Result}}
	data := struct {
		Filter        store.HistoryFilter
		Events        []store.HistoryEvent
		Refresh, Next string
	}{Filter: f, Events: list}
	if f.Before == 0 {
		data.Refresh = "/history?" + query.Encode()
	}
	if more {
		query.Set("before", strconv.FormatInt(list[len(list)-1].ID, 10))
		data.Next = "/history?" + query.Encode()
	}
	return r.render("history", "page.history", data)
}

func (s *server) audit(r *request) error {
	list, more, err := s.store.Audit(r.Context(), r.number("before"))
	if err != nil {
		return err
	}
	data := struct {
		Records []store.AuditRecord
		Next    string
	}{Records: list}
	if more {
		data.Next = "/audit?before=" + strconv.FormatInt(list[len(list)-1].ID, 10)
	}
	return r.render("audit", "page.audit", data)
}
