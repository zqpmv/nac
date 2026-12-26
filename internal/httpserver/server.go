// Package httpserver отдаёт веб-панель и служебные адреса.
package httpserver

import (
	"bytes"
	"context"
	_ "embed"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/zqpmv/nac/internal/i18n"
)

//go:embed status.html
var statusHTML string

type server struct {
	ping    func(context.Context) error
	version string
	texts   i18n.Catalog
	status  *template.Template
}

// New собирает обработчик. ping проверяет связь с базой.
func New(ping func(context.Context) error, version string) (http.Handler, error) {
	texts, err := i18n.Load()
	if err != nil {
		return nil, err
	}
	status, err := template.New("status").Funcs(template.FuncMap{"t": texts.T}).Parse(statusHTML)
	if err != nil {
		return nil, err
	}
	s := &server{ping: ping, version: version, texts: texts, status: status}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	// healthz: процесс жив. readyz: готов работать, то есть база отвечает.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.ready)
	return securityHeaders(mux), nil
}

func (s *server) databaseOK(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.ping(ctx); err != nil {
		slog.Error("database check failed", "err", err)
		return false
	}
	return true
}

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	if !s.databaseOK(r.Context()) {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, "ok\n")
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	lang := r.URL.Query().Get("lang")
	if !i18n.Known(lang) {
		lang = i18n.Match(r.Header.Get("Accept-Language"))
	}
	var buf bytes.Buffer
	err := s.status.Execute(&buf, map[string]any{
		"Lang": lang, "Version": s.version, "DatabaseOK": s.databaseOK(r.Context()),
	})
	if err != nil {
		slog.Error("render failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Vary", "Accept-Language")
	buf.WriteTo(w)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
