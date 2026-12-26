package store

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// LocalNode стоит рядом с сервером, его токен сервер выдаёт сам.
const LocalNode = "local"

// CreateNode регистрирует новый узел и возвращает его секрет.
func (s *Store) CreateNode(ctx context.Context, a Actor, name string) (string, error) {
	name = strings.TrimSpace(name)
	if err := checkName(name); err != nil {
		return "", err
	}
	secret := randomHex(32)
	return secret, s.change(ctx, a, "node.create", "", "INSERT INTO nodes (name, token_hash) VALUES ($1, $2) RETURNING name", name, tokenHash(secret))
}

// RenewNode выдаёт узлу новый секрет, прежний сразу перестаёт действовать.
func (s *Store) RenewNode(ctx context.Context, a Actor, id int64) (string, error) {
	secret := randomHex(32)
	return secret, s.change(ctx, a, "node.token", "", "UPDATE nodes SET token_hash = $2 WHERE id = $1 AND name <> $3 RETURNING name", id, tokenHash(secret), LocalNode)
}

func (s *Store) DeleteNode(ctx context.Context, a Actor, id int64) error {
	return s.change(ctx, a, "node.delete", "", "DELETE FROM nodes WHERE id = $1 AND name <> $2 RETURNING name", id, LocalNode)
}

func (s *Store) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := s.pool.Query(ctx, "SELECT id, name, enabled, last_seen_at, coalesce(last_seen_at > now() - interval '30 seconds', false) FROM nodes ORDER BY name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Node])
}

type Backup struct {
	At    time.Time
	File  string
	Size  int64
	Error string
}

func (s *Store) Backups(ctx context.Context) ([]Backup, error) {
	rows, err := s.pool.Query(ctx, "SELECT at, file, size, error FROM backups ORDER BY id DESC LIMIT 10")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Backup])
}

// Metrics пишет показатели в формате Prometheus.
func (s *Store) Metrics(ctx context.Context, w io.Writer) error {
	var devices, online, accepted, denied, observed, waiting int
	var backup *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM sessions x WHERE NOT (`+endedSQL+`)),
			count(*) FILTER (WHERE accepted AND NOT observed), count(*) FILTER (WHERE NOT accepted), count(*) FILTER (WHERE observed),
			(SELECT count(*) FROM notifications WHERE sent_at IS NULL AND created_at > now() - interval '1 day'),
			(SELECT max(at) FROM backups WHERE error = '')
		FROM auth_events WHERE at > now() - interval '5 minutes'`).
		Scan(&devices, &online, &accepted, &denied, &observed, &waiting, &backup); err != nil {
		return err
	}
	nodes, err := s.Nodes(ctx)
	if err != nil {
		return err
	}
	gauge := func(name, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name) }
	gauge("nac_devices", "Registered devices.")
	fmt.Fprintf(w, "nac_devices %d\n", devices)
	gauge("nac_sessions", "Devices online according to RADIUS accounting.")
	fmt.Fprintf(w, "nac_sessions %d\n", online)
	gauge("nac_access_decisions_5m", "Access decisions in the last 5 minutes.")
	fmt.Fprintf(w, "nac_access_decisions_5m{result=\"accepted\"} %d\nnac_access_decisions_5m{result=\"denied\"} %d\nnac_access_decisions_5m{result=\"observed\"} %d\n",
		accepted, denied, observed)
	gauge("nac_notifications_waiting", "Notifications not delivered yet.")
	fmt.Fprintf(w, "nac_notifications_waiting %d\n", waiting)
	if backup != nil {
		gauge("nac_last_backup_timestamp_seconds", "Time of the last good backup.")
		fmt.Fprintf(w, "nac_last_backup_timestamp_seconds %d\n", backup.Unix())
	}
	gauge("nac_node_up", "Whether the RADIUS node is connected.")
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	for _, n := range nodes {
		up := 0
		if n.Online {
			up = 1
		}
		if n.Enabled {
			fmt.Fprintf(w, "nac_node_up{node=\"%s\"} %d\n", escape.Replace(n.Name), up)
		}
	}
	return nil
}
