package secretbox

import (
	"strings"
	"testing"
)

func TestBox(t *testing.T) {
	a, err := New(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New(strings.Repeat("cd", 32))
	sealed := a.Seal("switch", []byte("secret"))
	if got, err := a.Open("switch", sealed); err != nil || string(got) != "secret" {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := a.Open("authority", sealed); err == nil {
		t.Error("opened with another purpose")
	}
	if _, err := b.Open("switch", sealed); err == nil {
		t.Error("opened with another key")
	}
	for _, bad := range []string{"", "ab", strings.Repeat("zz", 32)} {
		if _, err := New(bad); err == nil {
			t.Errorf("accepted key %q", bad)
		}
	}
}
