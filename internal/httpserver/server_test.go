package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServer(t *testing.T) {
	up := func(context.Context) error { return nil }
	down := func(context.Context) error { return errors.New("down") }
	cases := []struct {
		name, path, accept string
		ping               func(context.Context) error
		status             int
		body               string
	}{
		{"alive without database", "/healthz", "", down, 200, "ok"},
		{"ready", "/readyz", "", up, 200, "ok"},
		{"not ready", "/readyz", "", down, 503, "database unavailable"},
		{"browser language", "/", "ru-RU", up, 200, "Контроль доступа к сети"},
		{"explicit language", "/?lang=en", "ru-RU", up, 200, "Network access control"},
		{"unknown language", "/?lang=xx", "ru", up, 200, "Контроль доступа к сети"},
		{"database down", "/?lang=en", "", down, 200, "unavailable"},
		{"unknown page", "/nope", "", up, 404, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := New(c.ping, "test")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, c.path, nil)
			r.Header.Set("Accept-Language", c.accept)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.status || !strings.Contains(w.Body.String(), c.body) {
				t.Fatalf("got %d: %s", w.Code, w.Body)
			}
			if w.Header().Get("Content-Security-Policy") == "" {
				t.Error("no Content-Security-Policy")
			}
		})
	}
}
