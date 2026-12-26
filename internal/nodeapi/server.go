// Package nodeapi связывает сервер NAC с узлами RADIUS.
//
// Узел обращается к серверу сам, по TLS. Токен узла содержит отпечаток корневого сертификата, поэтому узел
// узнаёт сервер без предварительной настройки доверия, а сервер узнаёт узел по секрету из того же токена.
package nodeapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

// MaxRecords ограничивает число сообщений в одном запросе.
const MaxRecords = 500

const maxBody = 4 << 20

type Store interface {
	AuthenticateNode(ctx context.Context, secret string) (int64, error)
	SnapshotVersion(ctx context.Context) (string, error)
	Snapshot(ctx context.Context) (access.Snapshot, string, error)
	SaveRecords(ctx context.Context, nodeID int64, records []store.Record) error
	ClaimDisconnects(ctx context.Context, nodeID int64) ([]store.Disconnect, error)
}

// Certificates содержит сертификат узла с промежуточным и сертификаты, которыми проверяются компьютеры.
type Certificates struct {
	Chain []byte `json:"chain"` // PEM
	CA    []byte `json:"ca"`    // PEM
}

type handler struct {
	store Store
	ca    *pki.Authority
}

func NewHandler(s Store, ca *pki.Authority) http.Handler {
	h := &handler{s, ca}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /node/v1/snapshot", h.auth(h.snapshot))
	mux.HandleFunc("POST /node/v1/certificate", h.auth(h.certificate))
	mux.HandleFunc("POST /node/v1/records", h.auth(h.records))
	mux.HandleFunc("POST /node/v1/disconnects/claim", h.auth(h.claim))
	return mux
}

func (h *handler) auth(next func(http.ResponseWriter, *http.Request, int64) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id, err := h.store.AuthenticateNode(r.Context(), secret)
		if errors.Is(err, store.ErrNotFound) {
			slog.Warn("node rejected", "remote", r.RemoteAddr)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err == nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			err = next(w, r, id)
		}
		if err != nil {
			slog.Error("node request failed", "path", r.URL.Path, "node", id, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}
}

func (h *handler) snapshot(w http.ResponseWriter, r *http.Request, _ int64) error {
	// Обычно ничего не изменилось, и весь снимок собирать не нужно.
	if known := r.Header.Get("If-None-Match"); known != "" {
		version, err := h.store.SnapshotVersion(r.Context())
		if err != nil {
			return err
		}
		if known == version {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	snap, version, err := h.store.Snapshot(r.Context())
	if err != nil {
		return err
	}
	w.Header().Set("ETag", version)
	return writeJSON(w, snap)
}

func (h *handler) certificate(w http.ResponseWriter, r *http.Request, node int64) error {
	csr, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	cert, err := h.ca.SignNode(csr)
	if err != nil {
		http.Error(w, "bad certificate request", http.StatusBadRequest)
		return nil
	}
	slog.Info("node certificate issued", "node", node, "expires", cert.NotAfter)
	return writeJSON(w, Certificates{
		Chain: pki.PEM(cert, h.ca.Issuing.Cert),
		CA:    pki.PEM(h.ca.Root.Cert, h.ca.Issuing.Cert),
	})
}

func (h *handler) records(w http.ResponseWriter, r *http.Request, node int64) error {
	var records []store.Record
	if err := json.NewDecoder(r.Body).Decode(&records); err != nil || len(records) > MaxRecords {
		http.Error(w, "bad records", http.StatusBadRequest)
		return nil
	}
	if err := h.store.SaveRecords(r.Context(), node, records); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (h *handler) claim(w http.ResponseWriter, r *http.Request, node int64) error {
	list, err := h.store.ClaimDisconnects(r.Context(), node)
	if err != nil {
		return err
	}
	return writeJSON(w, list)
}

func writeJSON(w http.ResponseWriter, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
	return nil
}

// ServerTLS настраивает TLS сервера с указанными именами. Сертификат выпускается в памяти и обновляется на половине срока.
func ServerTLS(ca *pki.Authority, names ...string) *tls.Config {
	var mu sync.Mutex
	var current *tls.Certificate
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			if current == nil || halfLifePassed(current.Leaf) {
				next, err := ca.IssueServer(names...)
				if err != nil {
					return nil, err
				}
				current = next
			}
			return current, nil
		},
	}
}

func halfLifePassed(c *x509.Certificate) bool {
	return time.Now().After(c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2))
}
