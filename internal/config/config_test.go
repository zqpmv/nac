package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(file, []byte("postgres://file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name            string
		url, file, addr string
		want            Config
		fail            bool
	}{
		{name: "defaults", url: "postgres://env", want: Config{"postgres://env", ":8080"}},
		{name: "secret from file", file: file, addr: "127.0.0.1:9000", want: Config{"postgres://file", "127.0.0.1:9000"}},
		{name: "no database", fail: true},
		{name: "both sources", url: "postgres://env", file: file, fail: true},
		{name: "missing file", file: file + ".missing", fail: true},
		{name: "bad address", url: "postgres://env", addr: "8080", fail: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("NAC_DATABASE_URL", c.url)
			t.Setenv("NAC_DATABASE_URL_FILE", c.file)
			t.Setenv("NAC_LISTEN_ADDR", c.addr)
			got, err := Load()
			if (err != nil) != c.fail || got != c.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestLocalURL(t *testing.T) {
	for addr, want := range map[string]string{
		"":               "http://127.0.0.1:8080/x",
		"0.0.0.0:81":     "http://127.0.0.1:81/x",
		"[::]:82":        "http://127.0.0.1:82/x",
		"192.0.2.1:8083": "http://192.0.2.1:8083/x",
	} {
		t.Setenv("NAC_LISTEN_ADDR", addr)
		if got, err := LocalURL("/x"); err != nil || got != want {
			t.Errorf("%q: got %q, %v", addr, got, err)
		}
	}
}
