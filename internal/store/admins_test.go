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

// Одновременные попытки не должны проскочить мимо паузы, пока ни одна из них ещё не закончилась.
func TestParallelGuessing(t *testing.T) {
	s, ctx, address := testStore(t), context.Background(), netip.MustParseAddr("192.0.2.9")
	const password = "correct horse battery"
	if err := s.CreateFirstOwner(ctx, address, s.SetupCode(), "boss", password); err != nil {
		t.Fatal(err)
	}
	// Верный пароль счётчик не меняет, сколько бы раз им ни вошли.
	var token string
	for range 7 {
		var err error
		if token, err = s.Login(ctx, address, "", "boss", password); err != nil {
			t.Fatal(err)
		}
	}
	ses, err := s.Session(ctx, token, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PendingTOTP(ctx, ses.ID); err != nil {
		t.Fatal(err)
	}
	guess := func(name string, address netip.Addr, try func(netip.Addr) error, wrong UserError) {
		t.Helper()
		errc := make(chan error, 40)
		for range cap(errc) {
			go func() { errc <- try(address) }()
		}
		checked := 0
		for range cap(errc) {
			switch err := <-errc; {
			case errors.Is(err, wrong):
				checked++
			case !errors.Is(err, UserError("too_many_attempts")):
				t.Errorf("%s: %v", name, err)
			}
		}
		if checked != 5 {
			t.Errorf("%s: %d guesses were checked, want 5", name, checked)
		}
	}
	guess("code", address, func(a netip.Addr) error {
		_, _, err := s.Verify(ctx, ses, a, "", "000000")
		return err
	}, "bad_code")
	guess("password", netip.MustParseAddr("192.0.2.10"), func(a netip.Addr) error {
		_, err := s.Login(ctx, a, "", "boss", "wrong")
		return err
	}, "bad_login")
	if _, err := s.Login(ctx, address, "", "boss", password); !errors.Is(err, UserError("too_many_attempts")) {
		t.Errorf("the pause is over: %v", err)
	}
	if _, err := s.Login(ctx, netip.MustParseAddr("192.0.2.11"), "", "boss", password); err != nil {
		t.Errorf("login from another address: %v", err)
	}
}
