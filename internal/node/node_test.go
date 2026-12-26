package node

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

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
		s.add(store.Event{ID: id})
	}
	got, err := s.take()
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	// Отправка не удалась, узел перезапустился, последняя запись оборвана.
	s.add(store.Event{ID: "4"})
	f, _ := os.OpenFile(s.pending, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"id":"tor`)
	f.Close()
	if s, err = newSpool(dir, 3); err != nil {
		t.Fatal(err)
	}
	s.add(store.Event{ID: "5"})
	if got, _ = s.take(); len(got) != 3 || got[0].ID != "1" {
		t.Fatalf("unsent events are lost: %+v", got)
	}
	if err := s.done(); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.take(); len(got) != 2 || got[0].ID != "4" || got[1].ID != "5" {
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
	a := &api{record: func(e store.Event) { events = append(events, e) }}
	a.engine.Store(engine)
	body := `{"User-Name":{"type":"string","value":["00e0fc123456"]},"Calling-Station-Id":{"type":"string","value":["00-e0-fc-12-34-56"]},"NAS-Port":{"type":"integer","value":[7]}}`
	for _, c := range []struct {
		name, sw, body string
		status         int
	}{
		{"accept", "192.0.2.1", body, 200},
		{"reject", "192.0.2.2", body, 401},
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
	if len(events) != 2 || events[0].Port != "7" || !events[0].Accepted || events[1].Reason != access.ReasonUnknownSwitch {
		t.Errorf("events: %+v", events)
	}
}
