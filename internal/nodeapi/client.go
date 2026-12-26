package nodeapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

const tokenPrefix = "nac1"

// FormatToken собирает токен узла из отпечатка корневого сертификата и секрета.
func FormatToken(fingerprint, secret string) string {
	return tokenPrefix + "." + fingerprint + "." + secret
}

func parseToken(token string) (fingerprint, secret string, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) == 3 && parts[0] == tokenPrefix {
		if b, err := hex.DecodeString(parts[1]); err == nil && len(b) == 32 && parts[2] != "" {
			return parts[1], parts[2], nil
		}
	}
	return "", "", errors.New("malformed node token")
}

// TokenSecret достаёт секрет из токена, если тот выдан сервером с таким отпечатком.
func TokenSecret(token, fingerprint string) (string, bool) {
	f, secret, err := parseToken(token)
	return secret, err == nil && f == fingerprint
}

type Client struct {
	base   string
	secret string
	http   *http.Client
}

func NewClient(serverURL, token string) (*Client, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("server address must look like https://host:port, got %q", serverURL)
	}
	fingerprint, secret, err := parseToken(token)
	if err != nil {
		return nil, err
	}
	return &Client{strings.TrimRight(serverURL, "/"), secret, &http.Client{
		Timeout: 15 * time.Second,
		// Прокси не нужен: сервер находится в сети компании.
		Transport: &http.Transport{TLSClientConfig: pinnedTLS(fingerprint), ForceAttemptHTTP2: true, IdleConnTimeout: time.Minute},
	}}, nil
}

// pinnedTLS доверяет только цепочке, корневой сертификат которой имеет нужный отпечаток.
func pinnedTLS(fingerprint string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Стандартную проверку заменяет VerifyConnection: системные центры здесь ни при чём, а имя
		// в адресе может быть любым.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				if pki.Fingerprint(c) == fingerprint {
					roots.AddCert(c)
				} else {
					inter.AddCert(c)
				}
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: pki.ServerName, Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, header map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("server answered %s", resp.Status)
	}
	return resp, b, nil
}

// Snapshot возвращает nil, если настройки не изменились с версии known.
func (c *Client) Snapshot(ctx context.Context, known string) (*access.Snapshot, string, error) {
	header := map[string]string{}
	if known != "" {
		header["If-None-Match"] = known
	}
	resp, b, err := c.do(ctx, http.MethodGet, "/node/v1/snapshot", nil, header)
	if err != nil || resp.StatusCode == http.StatusNotModified {
		return nil, known, err
	}
	var s access.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, "", err
	}
	return &s, resp.Header.Get("ETag"), nil
}

func (c *Client) Certificate(ctx context.Context, csr []byte) (Certificates, error) {
	var out Certificates
	_, b, err := c.do(ctx, http.MethodPost, "/node/v1/certificate", csr, nil)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

// ClaimDisconnects забирает запросы администраторов на отключение.
func (c *Client) ClaimDisconnects(ctx context.Context) ([]store.Disconnect, error) {
	_, b, err := c.do(ctx, http.MethodPost, "/node/v1/disconnects/claim", nil, nil)
	if err != nil {
		return nil, err
	}
	var out []store.Disconnect
	return out, json.Unmarshal(b, &out)
}

func (c *Client) SendRecords(ctx context.Context, records []store.Record) error {
	b, err := json.Marshal(records)
	if err != nil {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, "/node/v1/records", b, map[string]string{"Content-Type": "application/json"})
	return err
}
