// Package access решает, кого пустить в сеть и в какой VLAN.
//
// Решение принимает узел RADIUS по своей копии настроек, поэтому пакет не обращается ни к базе, ни к сети.
package access

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	MethodCertificate = "certificate"
	MethodMAC         = "mac"
	MethodUnknown     = "unknown"
)

// Коды причин. Текст на нужном языке подставляет панель.
const (
	ReasonAllowed             = "allowed"
	ReasonQuarantine          = "quarantine"
	ReasonUnknownDevice       = "unknown_device"
	ReasonDeviceDisabled      = "device_disabled"
	ReasonDeviceExpired       = "device_expired"
	ReasonCertificateReplaced = "certificate_replaced"
	ReasonCertificateNeeded   = "certificate_needed"
	ReasonCertificateFailed   = "certificate_failed"
	ReasonMACMismatch         = "mac_mismatch"
	ReasonPolicyDeny          = "policy_deny"
	ReasonNoPolicy            = "no_policy"
	ReasonUnknownSwitch       = "unknown_switch"
)

// Snapshot содержит всё, что нужно узлу для работы без связи с сервером.
type Snapshot struct {
	Timezone       string   `json:"timezone"`
	QuarantineVLAN int      `json:"quarantine_vlan"` // 0: незнакомым устройствам отказ
	ObserveVLAN    int      `json:"observe_vlan"`    // не 0: режим наблюдения
	AutoDisconnect bool     `json:"auto_disconnect"` // отключать, если после изменения настроек решение стало другим
	Switches       []Switch `json:"switches"`
	Devices        []Device `json:"devices"`
	Policies       []Policy `json:"policies"` // в порядке проверки
}

type Switch struct {
	ID                          int64      `json:"id"`
	Address                     netip.Addr `json:"address"`
	Secret                      string     `json:"secret"`
	RequireMessageAuthenticator bool       `json:"require_message_authenticator"`
}

type Device struct {
	ID        int64      `json:"id"`
	Method    string     `json:"method"`
	Name      string     `json:"name"`
	MAC       string     `json:"mac"` // 12 символов без разделителей
	GroupID   int64      `json:"group_id"`
	Enabled   bool       `json:"enabled"`
	ExpiresAt *time.Time `json:"expires_at"`
	Serial    string     `json:"serial"` // действующий сертификат
}

// Policy: пустое условие означает «любое значение».
type Policy struct {
	ID       int64  `json:"id"`
	GroupID  int64  `json:"group_id"`
	SwitchID int64  `json:"switch_id"`
	Port     string `json:"port"`
	Weekdays []int  `json:"weekdays"` // 1: понедельник
	Hours    *Hours `json:"hours"`
	VLAN     int    `json:"vlan"` // 0: отказ
}

// Hours задаёт время суток в минутах от полуночи. Если From больше To, окно переходит через полночь
// и относится к дню, в который началось.
type Hours struct {
	From int `json:"from"`
	To   int `json:"to"`
}

type Request struct {
	Switch     netip.Addr
	Port       string
	UserName   string
	CallingMAC string
	// Заполнены, только если FreeRADIUS проверил сертификат.
	CertName, CertSerial string
}

type Decision struct {
	Accept   bool
	Observed bool // отказ не применён из-за режима наблюдения
	VLAN     int
	Method   string
	Identity string
	DeviceID int64
	PolicyID int64
	Reason   string
	Recheck  time.Duration // через сколько коммутатор должен спросить снова
}

const (
	maxRecheck = time.Hour
	minRecheck = 30 * time.Second
)

type Engine struct {
	snap     Snapshot
	loc      *time.Location
	switches map[netip.Addr]int64
	byName   map[string]*Device
	byMAC    map[string]*Device
	expires  map[int64]time.Time
}

func NewEngine(s Snapshot) (*Engine, error) {
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil {
		return nil, err
	}
	e := &Engine{snap: s, loc: loc, switches: map[netip.Addr]int64{}, byName: map[string]*Device{}, byMAC: map[string]*Device{}, expires: map[int64]time.Time{}}
	for _, sw := range s.Switches {
		e.switches[sw.Address] = sw.ID
	}
	for i := range s.Devices {
		d := &s.Devices[i]
		if d.ExpiresAt != nil {
			e.expires[d.ID] = *d.ExpiresAt
		}
		if d.Method == MethodCertificate {
			e.byName[d.Name] = d
		} else {
			e.byMAC[d.MAC] = d
		}
	}
	return e, nil
}

// Decide отвечает на запрос. Всё, что явно не разрешено, запрещено.
func (e *Engine) Decide(r Request, now time.Time) Decision {
	d := e.decide(r, now)
	d.Recheck = e.recheck(d, now)
	if !d.Accept && e.snap.ObserveVLAN != 0 {
		d.Accept, d.Observed, d.VLAN = true, true, e.snap.ObserveVLAN
	}
	return d
}

func (e *Engine) decide(r Request, now time.Time) Decision {
	out := Decision{Method: MethodUnknown, Identity: r.UserName}
	switchID, ok := e.switches[r.Switch]
	if !ok {
		out.Reason = ReasonUnknownSwitch
		return out
	}

	var dev *Device
	if r.CertName != "" {
		out.Method, out.Identity = MethodCertificate, strings.ToLower(r.CertName)
		dev = e.byName[out.Identity]
		if dev == nil {
			out.Reason = ReasonUnknownDevice
			return out
		}
	} else {
		mac, ok := NormalizeMAC(r.UserName)
		if !ok {
			out.Reason = ReasonCertificateNeeded
			return out
		}
		out.Method, out.Identity = MethodMAC, mac
		if calling, ok := NormalizeMAC(r.CallingMAC); !ok || calling != mac {
			out.Reason = ReasonMACMismatch
			return out
		}
		dev = e.byMAC[mac]
		if dev == nil {
			if out.Reason = ReasonUnknownDevice; e.snap.QuarantineVLAN != 0 {
				out.Accept, out.VLAN, out.Reason = true, e.snap.QuarantineVLAN, ReasonQuarantine
			}
			return out
		}
	}

	out.DeviceID = dev.ID
	switch {
	case !dev.Enabled:
		out.Reason = ReasonDeviceDisabled
		return out
	case dev.ExpiresAt != nil && !now.Before(*dev.ExpiresAt):
		out.Reason = ReasonDeviceExpired
		return out
	case out.Method == MethodCertificate && (dev.Serial == "" || normalizeSerial(r.CertSerial) != dev.Serial):
		out.Reason = ReasonCertificateReplaced
		return out
	}
	for _, p := range e.snap.Policies {
		if !p.matches(dev.GroupID, switchID, r.Port, now.In(e.loc)) {
			continue
		}
		out.PolicyID, out.VLAN, out.Accept = p.ID, p.VLAN, p.VLAN != 0
		if out.Reason = ReasonPolicyDeny; out.Accept {
			out.Reason = ReasonAllowed
		}
		return out
	}
	out.Reason = ReasonNoPolicy
	return out
}

func (p Policy) matches(group, switchID int64, port string, now time.Time) bool {
	if p.GroupID != 0 && p.GroupID != group || p.SwitchID != 0 && p.SwitchID != switchID || p.Port != "" && p.Port != port {
		return false
	}
	day := now
	if h := p.Hours; h != nil {
		m := now.Hour()*60 + now.Minute()
		switch {
		case h.From <= h.To:
			if m < h.From || m >= h.To {
				return false
			}
		case m < h.To:
			day = now.AddDate(0, 0, -1)
		case m < h.From:
			return false
		}
	}
	return len(p.Weekdays) == 0 || slices.Contains(p.Weekdays, isoWeekday(day))
}

func isoWeekday(t time.Time) int { return (int(t.Weekday())+6)%7 + 1 }

// recheck укорачивает сеанс, чтобы границы времени в политиках и конец временного доступа сработали вовремя.
func (e *Engine) recheck(d Decision, now time.Time) time.Duration {
	out := maxRecheck
	local := now.In(e.loc)
	sinceMidnight := time.Duration(local.Hour())*time.Hour + time.Duration(local.Minute())*time.Minute + time.Duration(local.Second())*time.Second
	edge := func(minute int) {
		left := time.Duration(minute)*time.Minute - sinceMidnight
		if left <= 0 {
			left += 24 * time.Hour
		}
		out = min(out, left)
	}
	for _, p := range e.snap.Policies {
		if p.Hours != nil {
			edge(p.Hours.From)
			edge(p.Hours.To)
		}
		if len(p.Weekdays) > 0 {
			edge(0)
		}
	}
	if expires, ok := e.expires[d.DeviceID]; ok && expires.After(now) {
		out = min(out, expires.Sub(now))
	}
	return max(out.Truncate(time.Second), minRecheck)
}

var macSeparators = strings.NewReplacer(":", "", "-", "", ".", "")

// NormalizeMAC приводит адрес к 12 строчным шестнадцатеричным символам.
func NormalizeMAC(s string) (string, bool) {
	s = macSeparators.Replace(strings.ToLower(s))
	return s, len(s) == 12 && strings.Trim(s, "0123456789abcdef") == ""
}

func normalizeSerial(s string) string { return strings.TrimLeft(strings.ToLower(s), "0") }
