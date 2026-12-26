package background

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

type gotify struct {
	store *store.Store
	texts i18n.Catalog
	http  *http.Client
}

func newGotify(st *store.Store, ca *pki.Authority, texts i18n.Catalog) (*gotify, error) {
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	roots.AddCert(ca.Root.Cert)
	return &gotify{st, texts, &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: roots}, IdleConnTimeout: time.Minute},
		// Токен не должен уйти на другой адрес.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// sendAll отправляет всё, что ждёт в очереди. Недоступный Gotify не ошибка: уведомление останется в очереди.
func (g *gotify) sendAll(ctx context.Context) error {
	for {
		n, settings, token, err := g.store.NextNotification(ctx)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		text, err := g.texts.Alert(settings.Language, n.Alert, n.Count)
		if err != nil {
			return err
		}
		failure := ""
		if err := g.send(ctx, settings.URL, token, text); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			failure = err.Error()
			slog.Warn("notification is not sent", "alert", n.Alert, "err", err)
		}
		if err := g.store.FinishNotification(ctx, n.ID, failure); err != nil {
			return err
		}
		if failure != "" {
			return nil
		}
	}
}

const priority = 8 // с такой важностью телефон подаёт звук

func (g *gotify) send(ctx context.Context, server, token, text string) error {
	body, err := json.Marshal(map[string]any{"title": "NAC", "message": text, "priority": priority})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/message", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gotify-Key", token)
	resp, err := g.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // адрес виден в настройках
		}
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	return nil
}
