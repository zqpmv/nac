// Package store хранит настройки и историю в PostgreSQL.
package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/secretbox"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	pool     *pgxpool.Pool
	box      *secretbox.Box
	timezone string
}

func New(pool *pgxpool.Pool, box *secretbox.Box, timezone string) *Store {
	return &Store{pool, box, timezone}
}

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Authority возвращает центр сертификации, при первом обращении создаёт его.
func (s *Store) Authority(ctx context.Context) (*pki.Authority, error) {
	var out *pki.Authority
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Два сервера при первом запуске не должны создать два разных центра.
		if _, err := tx.Exec(ctx, "LOCK TABLE authorities IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		pairs := map[string]pki.Pair{}
		rows, err := tx.Query(ctx, "SELECT kind, certificate, key_enc FROM authorities")
		if err != nil {
			return err
		}
		var kind string
		var der, sealed []byte
		if _, err := pgx.ForEachRow(rows, []any{&kind, &der, &sealed}, func() error {
			pair, err := s.openPair(kind, der, sealed)
			pairs[kind] = pair
			return err
		}); err != nil {
			return err
		}
		switch len(pairs) {
		case 2:
			out = &pki.Authority{Root: pairs["root"], Issuing: pairs["issuing"]}
			return nil
		case 1:
			return errors.New("certificate authority is incomplete, restore the database from a backup")
		}
		if out, err = pki.NewAuthority(); err != nil {
			return err
		}
		for kind, pair := range map[string]pki.Pair{"root": out.Root, "issuing": out.Issuing} {
			key, err := x509.MarshalPKCS8PrivateKey(pair.Key)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO authorities (kind, certificate, key_enc) VALUES ($1, $2, $3)",
				kind, pair.Cert.Raw, s.box.Seal("authority:"+kind, key)); err != nil {
				return err
			}
		}
		slog.Info("certificate authority created", "fingerprint", out.Fingerprint())
		return nil
	})
	return out, err
}

func (s *Store) openPair(kind string, der, sealed []byte) (pki.Pair, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return pki.Pair{}, err
	}
	plain, err := s.box.Open("authority:"+kind, sealed)
	if err != nil {
		return pki.Pair{}, err
	}
	key, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return pki.Pair{}, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || !ec.PublicKey.Equal(cert.PublicKey) {
		return pki.Pair{}, fmt.Errorf("%s key does not match its certificate", kind)
	}
	return pki.Pair{Cert: cert, Key: ec}, nil
}

// IssueCertificate выпускает сертификат компьютеру. Прежний сразу перестаёт действовать.
func (s *Store) IssueCertificate(ctx context.Context, ca *pki.Authority, device string) (pki.Pair, error) {
	var out pki.Pair
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, "SELECT id FROM devices WHERE auth_method = 'certificate' AND name = $1 FOR UPDATE", device).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("device %q: %w", device, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if out, err = ca.IssueClient(device); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE certificates SET revoked_at = now() WHERE device_id = $1 AND revoked_at IS NULL", id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO certificates (device_id, serial, not_before, not_after) VALUES ($1, $2, $3, $4)",
			id, out.Cert.SerialNumber.Text(16), out.Cert.NotBefore, out.Cert.NotAfter)
		return err
	})
	return out, err
}

const switchSecret = "switch-secret"

// Секрет попадает в настройки FreeRADIUS и в команды коммутатора, поэтому набор символов ограничен.
var secretRe = regexp.MustCompile(`^[A-Za-z0-9._-]{16,64}$`)

// AddSwitch заводит коммутатор. Пустой secret означает «придумать случайный». Возвращает действующий секрет.
func (s *Store) AddSwitch(ctx context.Context, name string, address netip.Addr, secret string, requireMA bool) (string, error) {
	if secret == "" {
		secret = randomHex(16)
	}
	if !secretRe.MatchString(secret) {
		return "", errors.New("RADIUS secret must be 16 to 64 characters: latin letters, digits, dot, dash, underscore")
	}
	_, err := s.pool.Exec(ctx, "INSERT INTO switches (name, address, secret_enc, require_message_authenticator) VALUES ($1, $2, $3, $4)",
		name, address.Unmap(), s.box.Seal(switchSecret, []byte(secret)), requireMA)
	return secret, err
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------- Узлы RADIUS ----------

func tokenHash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// AddNode регистрирует узел и возвращает секрет, с которым он обращается к серверу.
// Если узел уже есть, прежний секрет перестаёт действовать.
func (s *Store) AddNode(ctx context.Context, name string) (string, error) {
	secret := randomHex(32)
	_, err := s.pool.Exec(ctx, `INSERT INTO nodes (name, token_hash) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET token_hash = excluded.token_hash`, name, tokenHash(secret))
	return secret, err
}

// AuthenticateNode находит включённый узел по секрету и отмечает, что он на связи.
func (s *Store) AuthenticateNode(ctx context.Context, secret string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, "UPDATE nodes SET last_seen_at = now() WHERE token_hash = $1 AND enabled RETURNING id", tokenHash(secret)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// SnapshotVersion меняется вместе с содержимым Snapshot.
func (s *Store) SnapshotVersion(ctx context.Context) (string, error) {
	return s.version(ctx, s.pool)
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Store) version(ctx context.Context, q querier) (string, error) {
	var v int64
	err := q.QueryRow(ctx, "SELECT version FROM config_version").Scan(&v)
	return fmt.Sprintf("%d-%s", v, s.timezone), err
}

// Snapshot собирает настройки для узла. Версия относится ровно к этому содержимому.
func (s *Store) Snapshot(ctx context.Context) (out access.Snapshot, version string, err error) {
	out.Timezone = s.timezone
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err = pgx.BeginTxFunc(ctx, s.pool, opts, func(tx pgx.Tx) error {
		if version, err = s.version(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT coalesce(quarantine_vlan_id, 0), coalesce(observe_vlan_id, 0) FROM settings").
			Scan(&out.QuarantineVLAN, &out.ObserveVLAN); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, "SELECT id, address, secret_enc, require_message_authenticator FROM switches WHERE enabled ORDER BY id")
		if err != nil {
			return err
		}
		if out.Switches, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (sw access.Switch, err error) {
			var sealed []byte
			if err := row.Scan(&sw.ID, &sw.Address, &sealed, &sw.RequireMessageAuthenticator); err != nil {
				return sw, err
			}
			plain, err := s.box.Open(switchSecret, sealed)
			sw.Secret = string(plain)
			return sw, err
		}); err != nil {
			return err
		}

		rows, err = tx.Query(ctx, `SELECT d.id, d.auth_method, d.name, coalesce(replace(d.mac::text, ':', ''), ''), coalesce(d.group_id, 0),
				d.enabled, d.expires_at, coalesce(c.serial, '')
			FROM devices d LEFT JOIN certificates c ON c.device_id = d.id AND c.revoked_at IS NULL ORDER BY d.id`)
		if err != nil {
			return err
		}
		if out.Devices, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (d access.Device, err error) {
			err = row.Scan(&d.ID, &d.Method, &d.Name, &d.MAC, &d.GroupID, &d.Enabled, &d.ExpiresAt, &d.Serial)
			return d, err
		}); err != nil {
			return err
		}

		rows, err = tx.Query(ctx, `SELECT id, coalesce(group_id, 0), coalesce(switch_id, 0), coalesce(port, ''), coalesce(weekdays, '{}')::int[],
				(extract(epoch FROM time_from) / 60)::int, (extract(epoch FROM time_to) / 60)::int, coalesce(vlan_id, 0)
			FROM policies WHERE enabled ORDER BY priority`)
		if err != nil {
			return err
		}
		out.Policies, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (p access.Policy, err error) {
			var from, to *int
			err = row.Scan(&p.ID, &p.GroupID, &p.SwitchID, &p.Port, &p.Weekdays, &from, &to, &p.VLAN)
			if from != nil && to != nil {
				p.Hours = &access.Hours{From: *from, To: *to}
			}
			return p, err
		})
		return err
	})
	return out, version, err
}

// Event описывает одно решение узла.
type Event struct {
	ID       string     `json:"id"` // UUID
	At       time.Time  `json:"at"`
	Accepted bool       `json:"accepted"`
	Observed bool       `json:"observed"`
	Method   string     `json:"method"`
	Identity string     `json:"identity"`
	MAC      string     `json:"mac"`
	DeviceID int64      `json:"device_id"`
	PolicyID int64      `json:"policy_id"`
	Switch   netip.Addr `json:"switch"`
	Port     string     `json:"port"`
	VLAN     int        `json:"vlan"`
	Reason   string     `json:"reason"`
}

// SaveEvents сохраняет события узла. Повторно присланные пропускает.
func (s *Store) SaveEvents(ctx context.Context, nodeID int64, events []Event) error {
	batch := &pgx.Batch{}
	for _, e := range events {
		method := e.Method
		if method != access.MethodCertificate && method != access.MethodMAC {
			method = access.MethodUnknown
		}
		var mac *string
		if m, ok := access.NormalizeMAC(e.MAC); ok {
			mac = &m
		}
		var sw *netip.Addr
		if e.Switch.IsValid() {
			sw = &e.Switch
		}
		// Устройство или политику могли удалить, пока узел был без связи.
		batch.Queue(`INSERT INTO auth_events (event_id, node_id, at, accepted, observed, auth_method, identity, mac,
				device_id, policy_id, switch_address, port, vlan_id, reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::macaddr,
				(SELECT id FROM devices WHERE id = $9), (SELECT id FROM policies WHERE id = $10), $11, $12, nullif($13, 0), $14)
			ON CONFLICT (event_id) DO NOTHING`,
			e.ID, nodeID, e.At, e.Accepted, e.Observed, method, clean(e.Identity), mac,
			e.DeviceID, e.PolicyID, sw, clean(e.Port), e.VLAN, clean(e.Reason))
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// clean убирает из присланной по сети строки то, что PostgreSQL не примет, и ограничивает длину.
func clean(v string) string {
	v = strings.ReplaceAll(strings.ToValidUTF8(v, "?"), "\x00", "")
	if len(v) > 253 {
		v = strings.ToValidUTF8(v[:253], "")
	}
	return v
}
