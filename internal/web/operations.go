package web

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/nodeapi"
	"github.com/zqpmv/nac/internal/store"
)

// notifications настраивает отправку уведомлений через Gotify.
func (s *server) notifications(r *request) error {
	var data struct {
		Gotify store.Gotify
		List   []store.Notification
	}
	var err, loadErr error
	if data.Gotify, loadErr = s.store.Gotify(r.Context()); loadErr != nil {
		return loadErr
	}
	if r.post() {
		switch r.FormValue("action") {
		case "save":
			g := store.Gotify{Enabled: r.FormValue("enabled") != "", URL: r.FormValue("url"), Language: r.FormValue("language"),
				Kinds: r.Form["kind"], HasToken: data.Gotify.HasToken}
			if !i18n.Known(g.Language) {
				return errBadRequest
			}
			data.Gotify = g
			err = s.store.UpdateGotify(r.Context(), r.actor(), g, r.FormValue("token"))
		case "test":
			err = s.store.TestNotification(r.Context())
		default:
			return errBadRequest
		}
		if err == nil {
			return r.redirect("/settings/notifications?saved")
		}
	}
	if data.List, loadErr = s.store.Notifications(r.Context()); loadErr != nil {
		return loadErr
	}
	if err != nil {
		return r.invalid(err, "notifications", "page.notifications", data)
	}
	return r.render("notifications", "page.notifications", data)
}

// nodes управляет узлами RADIUS и показывает резервные копии.
func (s *server) nodes(r *request) error {
	var data struct {
		Nodes   []store.Node
		Backups []store.Backup
		Address string
		Token   string // показан один раз
	}
	var err error
	if r.post() {
		var secret string
		switch r.FormValue("action") {
		case "create":
			secret, err = s.store.CreateNode(r.Context(), r.actor(), r.FormValue("name"))
		case "token":
			secret, err = s.store.RenewNode(r.Context(), r.actor(), r.number("id"))
		case "delete":
			if err = s.store.DeleteNode(r.Context(), r.actor(), r.number("id")); err == nil {
				return r.redirect("/settings/nodes?saved")
			}
		default:
			return errBadRequest
		}
		if err == nil {
			data.Token = nodeapi.FormatToken(s.ca.Fingerprint(), secret)
		}
	}
	data.Address = s.address
	var loadErr error
	if data.Nodes, loadErr = s.store.Nodes(r.Context()); loadErr != nil {
		return loadErr
	}
	if data.Backups, loadErr = s.store.Backups(r.Context()); loadErr != nil {
		return loadErr
	}
	if err != nil {
		return r.invalid(err, "nodes", "page.nodes", data)
	}
	return r.render("nodes", "page.nodes", data)
}

// metrics отдаёт показатели Prometheus. Без токена в настройках сервера страницы как будто нет.
func (s *server) metrics(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" {
			http.NotFound(w, r)
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var buf strings.Builder
		if err := s.store.Metrics(r.Context(), &buf); err != nil {
			if !errors.Is(err, r.Context().Err()) {
				slog.Error("metrics failed", "err", err)
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write([]byte(buf.String()))
	}
}
