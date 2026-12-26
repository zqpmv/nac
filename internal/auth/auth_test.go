package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h := HashPassword("correct horse battery")
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "wrong") {
		t.Error("password check is broken")
	}
	if h == HashPassword("correct horse battery") {
		t.Error("salt is not used")
	}
	for _, bad := range []string{"", "junk", "$argon2id$v=19$m=1,t=1,p=1$$", "$argon2i$v=19$m=19456,t=2,p=1$AAAA$AAAA"} {
		if CheckPassword(bad, "") || CheckPassword(bad, "x") {
			t.Errorf("accepted with hash %q", bad)
		}
	}
	for p, ok := range map[string]bool{"short": false, "двенадцать б": true, strings.Repeat("a", 257): false} {
		if PasswordOK(p) != ok {
			t.Errorf("PasswordOK(%q) != %v", p, ok)
		}
	}
}

// Векторы из приложения B к RFC 6238, последние шесть цифр.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, code := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := TOTPCode(secret, unix/totpPeriod); got != code {
			t.Errorf("%d: got %s, want %s", unix, got, code)
		}
	}
}

func TestCheckTOTP(t *testing.T) {
	secret, now := NewTOTPSecret(), time.Unix(1_800_000_000, 0)
	step := now.Unix() / totpPeriod
	code := TOTPCode(secret, step)
	got, ok := CheckTOTP(secret, " "+code[:3]+" "+code[3:], now, 0)
	if !ok || got != step {
		t.Fatalf("got %d, %v", got, ok)
	}
	if _, ok := CheckTOTP(secret, code, now, step); ok {
		t.Error("code accepted twice")
	}
	if _, ok := CheckTOTP(secret, code, now.Add(30*time.Second), 0); !ok {
		t.Error("clock drift is not tolerated")
	}
	if _, ok := CheckTOTP(secret, code, now.Add(90*time.Second), 0); ok {
		t.Error("old code accepted")
	}
	if _, ok := CheckTOTP(secret, "", now, 0); ok {
		t.Error("empty code accepted")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes()
	if NormalizeRecoveryCode(" "+strings.ToUpper(codes[0])) != strings.ReplaceAll(codes[0], "-", "") {
		t.Error("typed code differs")
	}
}
