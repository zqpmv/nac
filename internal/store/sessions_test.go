package store

import (
	"context"
	"errors"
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
