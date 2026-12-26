package nodeapi

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"testing"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

type fakeStore struct{ records []store.Record }

func (f *fakeStore) AuthenticateNode(_ context.Context, secret string) (int64, error) {
	if secret == "good" {
		return 7, nil
	}
	return 0, store.ErrNotFound
}
func (f *fakeStore) SnapshotVersion(context.Context) (string, error) { return "v1", nil }
func (f *fakeStore) Snapshot(context.Context) (access.Snapshot, string, error) {
	return access.Snapshot{QuarantineVLAN: 99}, "v1", nil
}
func (f *fakeStore) SaveRecords(_ context.Context, _ int64, r []store.Record) error {
	f.records = append(f.records, r...)
	return nil
}

func (f *fakeStore) ClaimDisconnects(_ context.Context, nodeID int64) ([]store.Disconnect, error) {
	return []store.Disconnect{{ID: "x", Kind: "disconnect"}}, nil
}

func serve(t *testing.T, s Store, ca *pki.Authority, cfg *tls.Config) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: NewHandler(s, ca), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return "https://" + l.Addr().String()
}

func TestNodeAPI(t *testing.T) {
	ctx := context.Background()
	ca, err := pki.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := pki.NewAuthority()
	fs := &fakeStore{}
	url := serve(t, fs, ca, ServerTLS(ca, pki.ServerName))

	c, err := NewClient(url, FormatToken(ca.Fingerprint(), "good"))
	if err != nil {
		t.Fatal(err)
	}
	snap, version, err := c.Snapshot(ctx, "")
	if err != nil || version != "v1" || snap == nil || snap.QuarantineVLAN != 99 {
		t.Fatalf("got %+v, %q, %v", snap, version, err)
	}
	if snap, _, err := c.Snapshot(ctx, version); err != nil || snap != nil {
		t.Fatalf("unchanged snapshot: %+v, %v", snap, err)
	}
	if err := c.SendRecords(ctx, make([]store.Record, 2)); err != nil || len(fs.records) != 2 {
		t.Fatalf("events: %d, %v", len(fs.records), err)
	}
	if c.SendRecords(ctx, make([]store.Record, MaxRecords+1)) == nil {
		t.Error("oversized batch accepted")
	}

	bad, _ := NewClient(url, FormatToken(ca.Fingerprint(), "bad"))
	if _, _, err := bad.Snapshot(ctx, ""); err == nil {
		t.Error("wrong secret accepted")
	}
	impostor, _ := NewClient(serve(t, fs, other, ServerTLS(other, pki.ServerName)), FormatToken(ca.Fingerprint(), "good"))
	if _, _, err := impostor.Snapshot(ctx, ""); err == nil {
		t.Error("node trusted a server with another authority")
	}
	// Компьютер с настоящим сертификатом не должен сойти за сервер.
	pc, _ := ca.IssueClient(pki.ServerName)
	cfg := &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{pc.Cert.Raw, ca.Issuing.Cert.Raw, ca.Root.Cert.Raw}, PrivateKey: pc.Key}}}
	impostor, _ = NewClient(serve(t, fs, ca, cfg), FormatToken(ca.Fingerprint(), "good"))
	if _, _, err := impostor.Snapshot(ctx, ""); err == nil {
		t.Error("node trusted a client certificate")
	}
}

func TestNewClientRejectsBadInput(t *testing.T) {
	good := FormatToken("00000000000000000000000000000000000000000000000000000000000000ff", "s")
	for _, c := range [][2]string{{"http://nac:8443", good}, {"nac:8443", good}, {"https://nac", ""}, {"https://nac", "nac1.ff.s"}} {
		if _, err := NewClient(c[0], c[1]); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
}
