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
	want := func(url, addr string) Config {
		return Config{DatabaseURL: url, ListenAddr: addr, NodeAddr: ":8443", MasterKey: "key", Timezone: "UTC", Hostnames: "localhost", HistoryDays: 365}
	}
	cases := []struct {
		name string
		env  map[string]string
		want Config // пусто: ошибка
	}{
		{"defaults", nil, want("postgres://env", ":8080")},
		{"secret from file", map[string]string{"NAC_DATABASE_URL": "", "NAC_DATABASE_URL_FILE": file, "NAC_LISTEN_ADDR": "127.0.0.1:9000"},
			want("postgres://file", "127.0.0.1:9000")},
		{"no database", map[string]string{"NAC_DATABASE_URL": ""}, Config{}},
		{"no master key", map[string]string{"NAC_MASTER_KEY": ""}, Config{}},
		{"both sources", map[string]string{"NAC_DATABASE_URL_FILE": file}, Config{}},
		{"missing file", map[string]string{"NAC_DATABASE_URL": "", "NAC_DATABASE_URL_FILE": file + ".missing"}, Config{}},
		{"bad address", map[string]string{"NAC_LISTEN_ADDR": "8080"}, Config{}},
		{"bad node address", map[string]string{"NAC_NODE_LISTEN_ADDR": "8443"}, Config{}},
		{"certificate without key", map[string]string{"NAC_CERT_FILE": file}, Config{}},
		{"bad history period", map[string]string{"NAC_HISTORY_DAYS": "year"}, Config{}},
		{"bad timezone", map[string]string{"NAC_TIMEZONE": "Mars/Base"}, Config{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("NAC_DATABASE_URL", "postgres://env")
			t.Setenv("NAC_MASTER_KEY", "key")
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			got, err := Load()
			if (err != nil) != (c.want == Config{}) || got != c.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestLocalURL(t *testing.T) {
	for addr, want := range map[string]string{
		"":               "https://127.0.0.1:8080/x",
		"0.0.0.0:81":     "https://127.0.0.1:81/x",
		"[::]:82":        "https://127.0.0.1:82/x",
		"192.0.2.1:8083": "https://192.0.2.1:8083/x",
	} {
		t.Setenv("NAC_LISTEN_ADDR", addr)
		if got, err := LocalURL("/x"); err != nil || got != want {
			t.Errorf("%q: got %q, %v", addr, got, err)
		}
	}
}
