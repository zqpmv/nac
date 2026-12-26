package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if _, err := s.AddNode(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("192.0.2.1")
	now := time.Now().Truncate(time.Second)
	send := func(ago time.Duration, status, id, mac string, seconds, in int64) {
		t.Helper()
		u := SessionUpdate{At: now.Add(-ago), Status: status, Switch: address, ID: id, MAC: mac, Seconds: seconds, BytesIn: in}
		if err := s.SaveRecords(ctx, 1, []Record{{Session: &u}}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(ended bool) map[string]ActiveSession {
		t.Helper()
		rows, _, err := s.DeviceSessions(ctx, SessionFilter{Ended: ended})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]ActiveSession{}
		for _, r := range rows {
			out[r.MAC] = r
		}
		return out
	}
	const one, two, three = "00:e0:fc:00:00:01", "00:e0:fc:00:00:02", "00:e0:fc:00:00:03"

	send(20*time.Minute, StatusStart, "s1", one, 0, 0)
	send(5*time.Minute, StatusUpdate, "s1", one, 900, 500)
	send(10*time.Minute, StatusUpdate, "s1", one, 600, 100) // пришло позже, чем отправлено
	send(10*time.Minute, StatusUpdate, "s2", two, 600, 1)   // начало потерялось
	send(50*time.Minute, StatusStart, "s3", three, 0, 0)    // давно молчит
	on := list(false)
	if len(on) != 2 || on[one].BytesIn != 500 || !on[two].StartedAt.Equal(now.Add(-20*time.Minute)) {
		t.Fatalf("online: %+v", on)
	}
	if off := list(true); len(off) != 1 || off[three].EndedAt != nil {
		t.Fatalf("ended: %+v", off)
	}

	// Конец s1 потерялся, но устройство начало новый сеанс.
	send(4*time.Minute, StatusStart, "s4", one, 0, 0)
	send(3*time.Minute, StatusStop, "s4", one, 60, 900)
	send(3*time.Minute-time.Second, StatusUpdate, "s4", one, 60, 900)
	if on = list(false); len(on) != 1 {
		t.Fatalf("a late message opened the session: %+v", on)
	}
	send(2*time.Minute, StatusStart, "s4", one, 0, 0) // коммутатор использовал номер снова
	if on = list(false); len(on) != 2 || !on[one].StartedAt.Equal(now.Add(-2*time.Minute)) {
		t.Fatalf("online: %+v", on)
	}
	send(time.Minute, StatusReset, "", "", 0, 0)
	if on = list(false); len(on) != 0 {
		t.Fatalf("online after a switch restart: %+v", on)
	}
}

func TestDisconnectRequests(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	for _, name := range []string{"a", "b"} {
		if _, err := s.AddNode(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	address := netip.MustParseAddr("192.0.2.1")
	if _, err := s.CreateSwitch(ctx, CLI, Switch{Name: "sw", Address: address, Enabled: true, Platform: PlatformOther}, ""); err != nil {
		t.Fatal(err)
	}
	u := SessionUpdate{At: time.Now(), Status: StatusStart, Switch: address, ID: "s1", MAC: "00e0fc000001"}
	if err := s.SaveRecords(ctx, 1, []Record{{Session: &u}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestDisconnect(ctx, CLI, 1, "bounce"); !errors.Is(err, UserError("session_gone")) {
		t.Errorf("bounce on an unknown platform: %v", err)
	}
	if err := s.RequestDisconnect(ctx, CLI, 1, "disconnect"); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimDisconnects(ctx, 2)
	if err != nil || len(claimed) != 1 || claimed[0].MAC != "00e0fc000001" || claimed[0].Switch != address {
		t.Fatalf("got %+v, %v", claimed, err)
	}
	if again, err := s.ClaimDisconnects(ctx, 1); err != nil || len(again) != 0 {
		t.Fatalf("claimed twice: %+v, %v", again, err)
	}
	d := claimed[0]
	d.Result = "ok"
	auto := Disconnect{ID: "33333333-3333-4333-8333-333333333333", At: time.Now(), Switch: address, MAC: "00e0fc000002", Kind: "disconnect", Result: "timeout"}
	for range 2 {
		if err := s.SaveRecords(ctx, 2, []Record{{Disconnect: &d}, {Disconnect: &auto}}); err != nil {
			t.Fatal(err)
		}
	}
	s.exec(t, "INSERT INTO disconnects (created_at, switch_address, mac, kind, admin_login) VALUES (now() - interval '2 minutes', '192.0.2.1', '00e0fc000003', 'disconnect', 'x')")
	if old, err := s.ClaimDisconnects(ctx, 1); err != nil || len(old) != 0 {
		t.Fatalf("an old request is sent: %+v, %v", old, err)
	}
	list, err := s.Disconnects(ctx, 1, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("got %+v, %v", list, err)
	}
	for i, want := range []string{"timeout", "ok", "no_node"} {
		if list[i].Result != want {
			t.Errorf("%d: got %+v, want %s", i, list[i], want)
		}
	}
}

func TestSessionDevice(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if _, err := s.AddNode(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	const mac = "00:e0:fc:00:00:01"
	id, err := s.CreateDevice(ctx, CLI, Device{Method: "mac", Name: "printer", MAC: mac, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	address, now, events := netip.MustParseAddr("192.0.2.1"), time.Now().Truncate(time.Second), 0
	login := func(ago time.Duration, device int64, vlan int) Record {
		events++
		return Record{Event: &Event{ID: fmt.Sprintf("33333333-3333-4333-8333-%012d", events), At: now.Add(-ago), Accepted: vlan != 0, Method: "mac",
			Identity: mac, MAC: mac, DeviceID: device, Switch: address, VLAN: vlan, Reason: "allowed"}}
	}
	account := func(ago time.Duration, status string) Record {
		return Record{Session: &SessionUpdate{At: now.Add(-ago), Status: status, Switch: address, ID: "s1", MAC: mac}}
	}
	check := func(name string, wantDevice int64, wantVLAN int, records ...Record) {
		t.Helper()
		if err := s.SaveRecords(ctx, 1, records); err != nil {
			t.Fatal(err)
		}
		list, _, err := s.DeviceSessions(ctx, SessionFilter{})
		if err != nil || len(list) != 1 || list[0].DeviceID != wantDevice || list[0].VLAN != wantVLAN {
			t.Fatalf("%s: got %+v, %v, want device %d in VLAN %d", name, list, err, wantDevice, wantVLAN)
		}
		if own, _, err := s.DeviceSessions(ctx, SessionFilter{DeviceID: id}); err != nil || len(own) != int(wantDevice/id) {
			t.Fatalf("%s: sessions of the device: %+v, %v", name, own, err)
		}
	}
	check("quarantine", 0, 99, login(9*time.Minute, 0, 99), account(9*time.Minute, StatusStart))
	check("became known", id, 20, login(8*time.Minute, id, 20))
	check("moved to another VLAN", id, 30, login(7*time.Minute, id, 30))
	check("a denial does not change the session", id, 30, login(6*time.Minute, id, 0))
	s.exec(t, "DELETE FROM auth_events")
	check("history was cleaned up", id, 30, account(5*time.Minute, StatusUpdate))
}

// Поиск строит разные запросы, поэтому каждое сочетание условий должно выполняться.
func TestSearch(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if _, err := s.AddNode(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	address, at := netip.MustParseAddr("192.0.2.1"), time.Now()
	if _, err := s.CreateSwitch(ctx, CLI, Switch{Name: "Floor-2", Address: address, Enabled: true, Platform: PlatformOther}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDevice(ctx, CLI, Device{Method: "mac", Name: "100% printer", MAC: "00e0fc000001", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRecords(ctx, 1, []Record{
		{Event: &Event{ID: "33333333-3333-4333-8333-000000000001", At: at, Accepted: true, Method: "mac", Identity: "00e0fc000001", MAC: "00e0fc000001", DeviceID: 1, Switch: address, VLAN: 20, Reason: "allowed"}},
		{Session: &SessionUpdate{At: at, Status: StatusStart, Switch: address, ID: "s1", MAC: "00e0fc000001", Identity: "00e0fc000001", IP: "10.0.0.7"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		search                    string
		devices, sessions, events int
	}{
		{"", 1, 1, 1}, {"PRINTER", 1, 1, 1}, {"0%", 1, 1, 1}, {"1%p", 0, 0, 0}, {"E0-FC-00", 1, 1, 1}, {"floor", 0, 1, 1}, {"10.0.0.7", 0, 1, 0}, {"?", 0, 0, 0},
	} {
		devices, total, err := s.Devices(ctx, DeviceFilter{Search: tt.search})
		if err != nil || len(devices) != tt.devices || total != tt.devices {
			t.Errorf("devices %q: got %d of %d, %v, want %d", tt.search, len(devices), total, err, tt.devices)
		}
		if list, _, err := s.DeviceSessions(ctx, SessionFilter{Search: tt.search, Before: 100}); err != nil || len(list) != tt.sessions {
			t.Errorf("sessions %q: got %d, %v, want %d", tt.search, len(list), err, tt.sessions)
		}
		for result, want := range map[string]int{"": tt.events, "accepted": tt.events, "denied": 0, "observed": 0} {
			if list, _, err := s.History(ctx, HistoryFilter{Search: tt.search, Result: result, Before: 100}); err != nil || len(list) != want {
				t.Errorf("history %q %q: got %d, %v, want %d", tt.search, result, len(list), err, want)
			}
		}
	}
	if list, _, err := s.Devices(ctx, DeviceFilter{Search: "printer", GroupID: 5}); err != nil || len(list) != 0 {
		t.Errorf("devices of another group: %+v, %v", list, err)
	}
}
