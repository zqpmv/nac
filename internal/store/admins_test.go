package store

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestLastOwnerStays(t *testing.T) {
	s, ctx := testStore(t), context.Background()
	if err := s.CreateFirstOwner(ctx, netip.MustParseAddr("192.0.2.9"), s.SetupCode(), "first", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAdmin(ctx, CLI, "second", RoleOwner); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateFirstOwner(ctx, netip.Addr{}, s.SetupCode(), "third", "correct horse battery"); !errors.Is(err, UserError("setup_done")) {
		t.Errorf("setup works twice: %v", err)
	}
	// Два владельца одновременно отключают друг друга: получиться должно только у одного.
	errc := make(chan error, 2)
	for actor, target := range map[int64]int64{1: 2, 2: 1} {
		go func() { errc <- s.UpdateAdmin(ctx, Actor{ID: actor, Login: "x"}, target, RoleOwner, false) }()
	}
	a, b := <-errc, <-errc
	if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), UserError("last_owner")) {
		t.Fatalf("got %v and %v", a, b)
	}
	// Команда на сервере возвращает доступ и отключённому.
	for id := range int64(2) {
		if _, err := s.ResetAdmin(ctx, CLI, id+1); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Admins(ctx)
	if err != nil || len(list) != 2 || !list[0].Enabled || !list[1].Enabled || !list[0].MustChangePassword {
		t.Fatalf("got %+v, %v", list, err)
	}
}
