package web

import (
	"bytes"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	"github.com/zqpmv/nac/internal/node"
	"github.com/zqpmv/nac/internal/store"
)

var switchTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"t": func(string) (string, error) { return "", nil }, // настоящая функция зависит от языка
}).ParseFS(files, "switchconf/*"))

type setupPage struct {
	Switch   store.Switch
	Server   string
	Second   string // второй узел RADIUS, необязательно
	Ports    string
	Fallback int
	VLANs    []store.VLAN
	Commands string
}

// switchSetup собирает команды для настройки коммутатора.
func (s *server) switchSetup(r *request) error {
	id, err := r.id()
	if err != nil {
		return err
	}
	sw, err := s.store.Switch(r.Context(), id)
	if err != nil {
		return err
	}
	if sw.Platform == store.PlatformOther {
		return store.ErrNotFound
	}
	data := setupPage{Switch: sw, Server: s.address}
	if data.VLANs, err = s.store.VLANs(r.Context()); err != nil {
		return err
	}
	if !r.post() {
		return r.render("switch_setup", "page.switch_setup", data)
	}
	data.Server, data.Second = strings.TrimSpace(r.FormValue("server")), strings.TrimSpace(r.FormValue("second"))
	data.Ports, data.Fallback = r.FormValue("ports"), int(r.number("fallback"))
	if data.Commands, err = s.switchCommands(r, data); err != nil {
		return r.invalid(err, "switch_setup", "page.switch_setup", data)
	}
	return r.render("switch_setup", "page.switch_setup", data)
}

func (s *server) switchCommands(r *request, p setupPage) (string, error) {
	type radius struct {
		Address netip.Addr
		Source  string // с какого адреса спрашивать: по нему узел узнаёт коммутатор
		Weight  int    // коммутатор выбирает сервер с большим весом
	}
	servers := []radius{}
	for i, v := range []string{p.Server, p.Second} {
		if i > 0 && v == "" {
			continue
		}
		address, err := netip.ParseAddr(v)
		if err != nil || address.IsLoopback() || address.Zone() != "" || i > 0 && address == servers[0].Address {
			return "", store.UserError("address")
		}
		source := ""
		if p.Switch.Platform == store.PlatformHuaweiV200 && address.Is4() && p.Switch.Address.Is4() {
			source = " source ip-address " + p.Switch.Address.String()
		}
		servers = append(servers, radius{address, source, 80 - 40*i})
	}
	ports, ok := expandPorts(p.Ports)
	if !ok {
		return "", store.UserError("ports")
	}
	if len(p.VLANs) == 0 {
		return "", store.UserError("no_vlans")
	}
	var vlans []string
	known := p.Fallback == 0
	for i, v := range p.VLANs {
		if i%vlansInCommand == 0 {
			vlans = append(vlans, "")
		}
		vlans[len(vlans)-1] += " " + strconv.Itoa(v.ID)
		known = known || v.ID == p.Fallback
	}
	if !known {
		return "", store.UserError("invalid")
	}
	// Ключ читаем последним: просмотр попадает в журнал действий.
	secret, err := s.store.RevealSwitchSecret(r.Context(), r.actor(), p.Switch.ID)
	if err != nil {
		return "", err
	}
	t, err := switchTemplates.Clone()
	if err != nil {
		return "", err
	}
	t.Funcs(template.FuncMap{"t": func(key string) (string, error) { return s.texts.T(r.lang, key) }})
	var out bytes.Buffer
	err = t.ExecuteTemplate(&out, "huawei.txt", map[string]any{
		"V600": p.Switch.Platform == store.PlatformHuaweiV600, "Name": p.Switch.Name, "Local": p.Switch.Address,
		"Servers": servers, "Secret": secret, "VLANs": vlans, "Fallback": p.Fallback, "Ports": ports, "Probe": node.ProbeUser,
	})
	return out.String(), err
}

const (
	maxPorts       = 100
	vlansInCommand = 10 // больше VRP в одной команде не принимает
)

// Имя порта без пробелов: GigabitEthernet0/0/1, GE1/0/1. Диапазон: GE1/0/1-24.
var portRe = regexp.MustCompile(`^([A-Za-z][A-Za-z-]{0,30}(?:\d{1,3}/){1,3})(\d{1,3})(?:-(\d{1,3}))?$`)

func expandPorts(list string) ([]string, bool) {
	var out []string
	for _, item := range strings.FieldsFunc(list, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == ';' }) {
		m := portRe.FindStringSubmatch(item)
		if m == nil {
			return nil, false
		}
		from, _ := strconv.Atoi(m[2])
		to := from
		if m[3] != "" {
			to, _ = strconv.Atoi(m[3])
		}
		for n := from; n <= to; n++ {
			out = append(out, m[1]+strconv.Itoa(n))
		}
		if to < from || len(out) > maxPorts {
			return nil, false
		}
	}
	return out, len(out) > 0
}
