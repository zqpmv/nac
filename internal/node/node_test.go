package node

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/store"
)

func TestSpool(t *testing.T) {
	dir := t.TempDir()
	s, err := newSpool(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"1", "2", "3", "lost"} {
		s.add(store.Record{Event: &store.Event{ID: id}})
	}
	got, err := s.take()
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	// Отправка не удалась, узел перезапустился, последняя запись оборвана.
	s.add(store.Record{Event: &store.Event{ID: "4"}})
	f, _ := os.OpenFile(s.pending, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"id":"tor`)
	f.Close()
	if s, err = newSpool(dir, 3); err != nil {
		t.Fatal(err)
	}
	s.add(store.Record{Event: &store.Event{ID: "5"}})
	if got, _ = s.take(); len(got) != 3 || got[0].Event.ID != "1" {
		t.Fatalf("unsent events are lost: %+v", got)
	}
	if err := s.done(); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.take(); len(got) != 2 || got[0].Event.ID != "4" || got[1].Event.ID != "5" {
		t.Fatalf("got %+v", got)
	}
	s.done()
	if got, err = s.take(); got != nil || err != nil {
		t.Fatalf("queue must be empty: %+v, %v", got, err)
	}
}

func TestAuthorize(t *testing.T) {
	engine, err := access.NewEngine(access.Snapshot{
		Switches: []access.Switch{{ID: 1, Address: netip.MustParseAddr("192.0.2.1")}},
		Devices:  []access.Device{{ID: 1, Method: access.MethodMAC, MAC: "00e0fc123456", Enabled: true}},
		Policies: []access.Policy{{ID: 1, VLAN: 20}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []store.Event
	tr, _ := newTracker(t.TempDir() + "/admitted.json")
	a := &api{record: func(r store.Record) { events = append(events, *r.Event) }, decided: tr.decided}
	a.engine.Store(engine)
	body := `{"User-Name":{"type":"string","value":["00e0fc123456"]},"Calling-Station-Id":{"type":"string","value":["00-e0-fc-12-34-56"]},"NAS-Port":{"type":"integer","value":[7]}}`
	huawei := strings.Replace(body, `"NAS-Port":{"type":"integer","value":[7]}`, `"NAS-Port-Id":{"type":"string","value":["slot=0;subslot=0;port=25;vlanid=1;interfaceName=GigabitEthernet0/0/25"]}`, 1)
	for _, c := range []struct {
		name, sw, body string
		status         int
	}{
		{"accept", "192.0.2.1", body, 200},
		{"reject", "192.0.2.2", body, 401},
		{"huawei port", "192.0.2.1", huawei, 200},
		{"probe leaves no event", "192.0.2.1", `{"User-Name":{"type":"string","value":["nac-probe"]}}`, 401},
		{"no switch address", "", body, 400},
		{"broken json", "192.0.2.1", "{", 400},
	} {
		r := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(c.body))
		r.Header.Set("X-Switch", c.sw)
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("%s: got %d", c.name, w.Code)
		}
		if c.status == 200 && !strings.Contains(w.Body.String(), `"reply:Tunnel-Private-Group-Id":{"op":":=","value":"20"}`) {
			t.Errorf("%s: %s", c.name, w.Body)
		}
	}
	if len(events) != 3 || events[2].Port != "GigabitEthernet0/0/25" || events[0].Port != "7" || !events[0].Accepted || events[1].Reason != access.ReasonUnknownSwitch {
		t.Errorf("events: %+v", events)
	}
}

func TestAccounting(t *testing.T) {
	var got []store.Record
	a := &api{record: func(r store.Record) { got = append(got, r) }}
	send := func(body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/accounting", strings.NewReader(body))
		r.Header.Set("X-Switch", "192.0.2.1")
		w := httptest.NewRecorder()
		if a.handler().ServeHTTP(w, r); w.Code != http.StatusNoContent {
			t.Errorf("%s: got %d", body, w.Code)
		}
	}
	send(`{"Acct-Status-Type":{"type":"integer","value":["Interim-Update"]},"Acct-Session-Id":{"type":"string","value":["s1"]},
		"Acct-Input-Gigawords":{"type":"integer","value":[1]},"Acct-Input-Octets":{"type":"integer","value":[5]},"Acct-Delay-Time":{"type":"integer","value":[60]}}`)
	send(`{"Acct-Status-Type":{"type":"integer","value":[7]}}`)
	send(`{"Acct-Status-Type":{"type":"integer","value":["Start"]}}`) // без номера сеанса
	send(`{"Acct-Status-Type":{"type":"integer","value":[15]},"Acct-Session-Id":{"type":"string","value":["s1"]}}`)
	if len(got) != 2 || got[1].Session.Status != store.StatusReset {
		t.Fatalf("got %+v", got)
	}
	if s := got[0].Session; s.Status != store.StatusUpdate || s.BytesIn != 1<<32+5 || time.Since(s.At) < time.Minute {
		t.Errorf("got %+v", s)
	}
}

func TestChangedDecisionDisconnects(t *testing.T) {
	sw := access.Switch{ID: 1, Address: netip.MustParseAddr("192.0.2.1"), Secret: "s"}
	engine := func(vlan int, enabled bool) *access.Engine {
		e, err := access.NewEngine(access.Snapshot{Switches: []access.Switch{sw},
			Devices:  []access.Device{{ID: 1, Method: access.MethodMAC, MAC: "00e0fc123456", Enabled: enabled}},
			Policies: []access.Policy{{ID: 1, VLAN: vlan}}})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	path := t.TempDir() + "/admitted.json"
	for _, c := range []struct {
		name string
		next *access.Engine
		sent int
	}{
		{"nothing changed", engine(20, true), 0},
		{"another VLAN", engine(30, true), 1},
		{"disabled", engine(20, false), 1},
	} {
		tr, err := newTracker(path)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		req := access.Request{Switch: sw.Address, CallingMAC: "00-E0-FC-12-34-56", UserName: "00e0fc123456"}
		d := engine(20, true).Decide(req, now)
		if !d.Accept {
			t.Fatalf("not admitted: %+v", d)
		}
		tr.decided(req, d, now)
		if err := tr.save(); err != nil {
			t.Fatal(err)
		}
		if tr, err = newTracker(path); err != nil { // узел перезапустился
			t.Fatal(err)
		}
		done := make(chan store.Disconnect, 5)
		disc := newDisconnector(tr, func(r store.Record) { done <- *r.Disconnect })
		disc.send = func(_ context.Context, to netip.AddrPort, secret, kind, mac string) string {
			return strings.Join([]string{to.String(), secret, kind, mac}, " ")
		}
		disc.refresh(t.Context(), c.next, []access.Switch{sw})
		disc.refresh(t.Context(), c.next, []access.Switch{sw}) // второй раз отключать нечего
		for range c.sent {
			if r := <-done; r.Result != "192.0.2.1:3799 s disconnect 00e0fc123456" {
				t.Errorf("%s: %s", c.name, r.Result)
			}
		}
		time.Sleep(20 * time.Millisecond)
		if len(done) != 0 {
			t.Errorf("%s: extra disconnect", c.name)
		}
		if old := tr.outdated(c.next, now.Add(48*time.Hour)); old != nil || len(tr.entries) != 0 {
			t.Errorf("%s: old entries stay: %v", c.name, tr.entries)
		}
	}
}
