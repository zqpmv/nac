package access

import (
	"net/netip"
	"testing"
	"time"
)

var (
	sw1 = netip.MustParseAddr("192.0.2.1")
	sw2 = netip.MustParseAddr("192.0.2.2")
	// Среда, 12:00 UTC.
	noon = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
)

const (
	staff, printers = 1, 2
	printerMAC      = "00e0fc123456"
)

func testSnapshot() Snapshot {
	return Snapshot{
		Timezone: "UTC",
		Switches: []Switch{{ID: 1, Address: sw1}, {ID: 2, Address: sw2}},
		Devices: []Device{
			{ID: 1, Method: MethodCertificate, Name: "pc-01", GroupID: staff, Enabled: true, Serial: "abc1"},
			{ID: 2, Method: MethodMAC, Name: "printer", MAC: printerMAC, GroupID: printers, Enabled: true},
		},
		Policies: []Policy{{ID: 1, GroupID: staff, VLAN: 10}, {ID: 2, GroupID: printers, VLAN: 20}},
	}
}

func TestDecide(t *testing.T) {
	pc := Request{Switch: sw1, Port: "p1", UserName: "host/pc-01", CertName: "PC-01", CertSerial: "0ABC1"}
	printer := Request{Switch: sw1, Port: "p1", UserName: "00e0-fc12-3456", CallingMAC: "00:E0:FC:12:34:56"}
	stranger := Request{Switch: sw1, UserName: "aabbccddeeff", CallingMAC: "aa-bb-cc-dd-ee-ff"}
	with := func(r Request, f func(*Request)) Request { f(&r); return r }
	cases := []struct {
		name   string
		mod    func(*Snapshot)
		req    Request
		vlan   int // 0: отказ
		reason string
	}{
		{"certificate", nil, pc, 10, ReasonAllowed},
		{"replaced certificate", nil, with(pc, func(r *Request) { r.CertSerial = "ff" }), 0, ReasonCertificateReplaced},
		{"certificate never issued", func(s *Snapshot) { s.Devices[0].Serial = "" }, with(pc, func(r *Request) { r.CertSerial = "" }), 0, ReasonCertificateReplaced},
		{"unknown certificate name", nil, with(pc, func(r *Request) { r.CertName = "other" }), 0, ReasonUnknownDevice},
		{"certificate named as a mac", nil, with(pc, func(r *Request) { r.CertName = printerMAC }), 0, ReasonUnknownDevice},
		{"mac", nil, printer, 20, ReasonAllowed},
		{"mac mismatch", nil, with(printer, func(r *Request) { r.CallingMAC = "00:00:00:00:00:01" }), 0, ReasonMACMismatch},
		{"no calling station", nil, with(printer, func(r *Request) { r.CallingMAC = "" }), 0, ReasonMACMismatch},
		{"password instead of certificate", nil, with(printer, func(r *Request) { r.UserName = "ivan" }), 0, ReasonCertificateNeeded},
		{"unknown mac", nil, stranger, 0, ReasonUnknownDevice},
		{"unknown mac to quarantine", func(s *Snapshot) { s.QuarantineVLAN = 99 }, stranger, 99, ReasonQuarantine},
		{"disabled is not quarantine", func(s *Snapshot) { s.QuarantineVLAN = 99; s.Devices[1].Enabled = false }, printer, 0, ReasonDeviceDisabled},
		{"expired", func(s *Snapshot) { s.Devices[0].ExpiresAt = &noon }, pc, 0, ReasonDeviceExpired},
		{"unknown switch", nil, with(pc, func(r *Request) { r.Switch = netip.MustParseAddr("192.0.2.9") }), 0, ReasonUnknownSwitch},
		{"no policy", func(s *Snapshot) { s.Policies = nil }, pc, 0, ReasonNoPolicy},
		{"first policy wins", func(s *Snapshot) { s.Policies = append([]Policy{{ID: 3}}, s.Policies...) }, pc, 0, ReasonPolicyDeny},
		{"other switch is skipped", func(s *Snapshot) { s.Policies = append([]Policy{{ID: 3, SwitchID: 2}}, s.Policies...) }, pc, 10, ReasonAllowed},
		{"other port is skipped", func(s *Snapshot) { s.Policies = append([]Policy{{ID: 3, Port: "p2", VLAN: 30}}, s.Policies...) }, pc, 10, ReasonAllowed},
		{"port matches", func(s *Snapshot) { s.Policies = append([]Policy{{ID: 3, Port: "p1", VLAN: 30}}, s.Policies...) }, pc, 30, ReasonAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := testSnapshot()
			if c.mod != nil {
				c.mod(&s)
			}
			e, err := NewEngine(s)
			if err != nil {
				t.Fatal(err)
			}
			d := e.Decide(c.req, noon)
			if d.Accept != (c.vlan != 0) || d.VLAN != c.vlan || d.Reason != c.reason || d.Observed {
				t.Fatalf("got %+v", d)
			}
			// В режиме наблюдения отказ заменяется доступом, но причина остаётся.
			s.ObserveVLAN = 77
			e, _ = NewEngine(s)
			d = e.Decide(c.req, noon)
			if denied := c.vlan == 0; !d.Accept || d.Reason != c.reason || d.Observed != denied || denied && d.VLAN != 77 {
				t.Fatalf("observe: got %+v", d)
			}
		})
	}
}

func TestSchedule(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	day, night := &Hours{9 * 60, 18 * 60}, &Hours{22 * 60, 6 * 60}
	// 2026-12-25 пятница, 26 суббота, 27 воскресенье.
	for _, c := range []struct {
		name     string
		hours    *Hours
		weekdays []int
		at       string
		want     bool
	}{
		{"start is included", day, nil, "2026-12-25 09:00", true},
		{"end is excluded", day, nil, "2026-12-25 18:00", false},
		{"weekday", nil, []int{5}, "2026-12-25 23:59", true},
		{"sunday is 7", nil, []int{7}, "2026-12-27 10:00", true},
		{"wrong weekday", day, []int{6}, "2026-12-25 10:00", false},
		{"night before midnight", night, []int{5}, "2026-12-25 23:00", true},
		{"night belongs to its first day", night, []int{5}, "2026-12-26 05:00", true},
		{"next night does not", night, []int{5}, "2026-12-26 23:00", false},
		{"outside the night", night, nil, "2026-12-25 12:00", false},
	} {
		if got := (Policy{Hours: c.hours, Weekdays: c.weekdays}).matches(0, 0, "", at(c.at)); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestRecheck(t *testing.T) {
	req := Request{Switch: sw1, CertName: "pc-01", CertSerial: "abc1"}
	for _, c := range []struct {
		name string
		mod  func(*Snapshot)
		want time.Duration
	}{
		{"default", func(*Snapshot) {}, time.Hour},
		{"window ends in 20 minutes", func(s *Snapshot) { s.Policies[0].Hours = &Hours{0, 12*60 + 20} }, 20 * time.Minute},
		{"another policy starts in 5 minutes", func(s *Snapshot) { s.Policies[1].Hours = &Hours{12*60 + 5, 0} }, 5 * time.Minute},
		{"local time is used", func(s *Snapshot) { s.Timezone = "Asia/Jerusalem"; s.Policies[0].Hours = &Hours{0, 14*60 + 10} }, 10 * time.Minute},
		{"access expires", func(s *Snapshot) { v := noon.Add(90 * time.Second); s.Devices[0].ExpiresAt = &v }, 90 * time.Second},
		{"not too often", func(s *Snapshot) { v := noon.Add(time.Second); s.Devices[0].ExpiresAt = &v }, minRecheck},
	} {
		s := testSnapshot()
		c.mod(&s)
		e, err := NewEngine(s)
		if err != nil {
			t.Fatal(err)
		}
		if d := e.Decide(req, noon); d.Recheck != c.want || !d.Accept {
			t.Errorf("%s: got %+v", c.name, d)
		}
	}
}
