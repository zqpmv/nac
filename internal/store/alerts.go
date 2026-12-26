package store

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AlertKinds перечисляет, о чём можно уведомлять. Администратор выбирает нужное.
var AlertKinds = []string{"unknown", "denied", "switches", "nodes", "admins", "backups"}

type alert struct {
	kind  string        // пусто: отправляется всегда
	pause time.Duration // не чаще одного уведомления за это время, остальные складываются в число
}

// Alerts содержит все уведомления. В них нет имён и адресов: текст проходит через чужие серверы.
var Alerts = map[string]alert{
	"unknown":       {"unknown", 5 * time.Minute},
	"denied":        {"denied", 5 * time.Minute},
	"switch_silent": {"switches", 15 * time.Minute},
	"node_down":     {"nodes", 0},
	"node_up":       {"nodes", 0},
	"admins":        {"admins", 0},
	"login_attack":  {"admins", time.Hour},
	"backup_failed": {"backups", time.Hour},
	"backup_old":    {"backups", 24 * time.Hour},
	"test":          {"", 0},
}

type Gotify struct {
	Enabled  bool
	URL      string
	Language string
	Kinds    []string
	HasToken bool
}

func (g Gotify) Wants(kind string) bool { return slices.Contains(g.Kinds, kind) }

const gotifyToken = "gotify-token"

func (s *Store) Gotify(ctx context.Context) (g Gotify, err error) {
	err = s.pool.QueryRow(ctx, "SELECT enabled, url, language, kinds, token_enc IS NOT NULL FROM gotify").
		Scan(&g.Enabled, &g.URL, &g.Language, &g.Kinds, &g.HasToken)
	return g, err
}

// UpdateGotify сохраняет настройки уведомлений. Пустой token оставляет прежний.
func (s *Store) UpdateGotify(ctx context.Context, a Actor, g Gotify, token string) error {
	g.URL, token = strings.TrimRight(strings.TrimSpace(g.URL), "/"), strings.TrimSpace(token)
	if u, err := url.Parse(g.URL); g.URL != "" || g.Enabled {
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return UserError("gotify_url")
		}
	}
	for _, k := range g.Kinds {
		if !slices.Contains(AlertKinds, k) {
			return UserError("invalid")
		}
	}
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return UserError("gotify_token")
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		var old string
		var sealed []byte
		if err := tx.QueryRow(ctx, "SELECT url, token_enc FROM gotify FOR UPDATE").Scan(&old, &sealed); err != nil {
			return err
		}
		if token != "" {
			sealed = s.box.Seal(gotifyToken, []byte(token))
		} else if old != g.URL {
			sealed = nil // прежний токен нельзя отдавать другому серверу
		}
		if g.Enabled && sealed == nil {
			return UserError("gotify_token")
		}
		if _, err := tx.Exec(ctx, "UPDATE gotify SET enabled = $1, url = $2, token_enc = $3, language = $4, kinds = $5",
			g.Enabled, g.URL, sealed, g.Language, append([]string{}, g.Kinds...)); err != nil {
			return err
		}
		details := "enabled=false"
		if g.Enabled {
			details = "enabled=true kinds=" + strings.Join(g.Kinds, ",")
		}
		return s.audit(ctx, tx, a, "notifications.update", g.URL, details)
	})
}

// TestNotification ставит в очередь пробное уведомление.
func (s *Store) TestNotification(ctx context.Context) error {
	g, err := s.Gotify(ctx)
	if err != nil {
		return err
	}
	if !g.Enabled {
		return UserError("gotify_off")
	}
	return s.tx(ctx, func(tx pgx.Tx) error { return notify(ctx, tx, g, "test", 1) })
}

func notify(ctx context.Context, tx pgx.Tx, g Gotify, name string, count int) error {
	a := Alerts[name]
	if count == 0 || !g.Enabled || a.kind != "" && !g.Wants(a.kind) {
		return nil
	}
	if a.pause > 0 {
		tag, err := tx.Exec(ctx, "UPDATE notifications SET count = count + $2 WHERE alert = $1 AND sent_at IS NULL AND created_at > now() - interval '1 day'", name, count)
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO notifications (alert, count, send_after) VALUES ($1, $2,
		greatest(now(), (SELECT max(sent_at) FROM notifications WHERE alert = $1) + $3::interval))`, name, count, a.pause)
	return err
}

// CollectAlerts ищет новые поводы для уведомлений. nodes: проверять ли связь с узлами.
func (s *Store) CollectAlerts(ctx context.Context, nodes bool) error {
	g, err := s.Gotify(ctx)
	if err != nil {
		return err
	}
	if err := s.follow(ctx, "alerts.events", "auth_events", func(tx pgx.Tx, from, to int64) (int64, error) {
		// Одно и то же устройство стучится снова и снова: считаем его раз в сутки.
		const fresh = `SELECT count(DISTINCT coalesce(e.mac::text, e.identity)) FROM auth_events e
			WHERE e.id > $1 AND e.id <= $2 AND %s AND NOT EXISTS (SELECT FROM auth_events o
				WHERE o.id <= $1 AND o.mac = e.mac AND o.reason = e.reason AND o.at > now() - interval '1 day')`
		for name, where := range map[string]string{
			"unknown": "e.device_id IS NULL AND e.reason IN ('unknown_device', 'quarantine')",
			"denied":  "NOT (e.device_id IS NULL AND e.reason IN ('unknown_device', 'quarantine')) AND (NOT e.accepted OR e.observed)",
		} {
			var n int
			if err := tx.QueryRow(ctx, strings.Replace(fresh, "%s", where, 1), from, to).Scan(&n); err != nil {
				return 0, err
			}
			if err := notify(ctx, tx, g, name, n); err != nil {
				return 0, err
			}
		}
		return to, nil
	}); err != nil {
		return err
	}
	if err := s.follow(ctx, "alerts.audit", "audit_log", func(tx pgx.Tx, from, to int64) (int64, error) {
		var changes, failures int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action LIKE 'admin.%'), count(*) FILTER (WHERE action = 'login.failed')
			FROM audit_log WHERE id > $1 AND id <= $2`, from, to).Scan(&changes, &failures); err != nil {
			return 0, err
		}
		if err := notify(ctx, tx, g, "admins", changes); err != nil || failures == 0 {
			return to, err
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action = 'login.failed' AND id <= $1 AND at > now() - interval '10 minutes'", to).Scan(&failures); err != nil {
			return 0, err
		}
		if failures < 5 {
			return to, nil
		}
		return to, notify(ctx, tx, g, "login_attack", failures)
	}); err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		checks := []struct{ name, sql string }{
			{"switch_silent", `WITH d AS (UPDATE disconnects SET checked = true
				WHERE NOT checked AND (result <> '' OR created_at < now() - interval '2 minutes') RETURNING result)
				SELECT count(*) FROM d WHERE result <> 'ok'`},
			{"backup_failed", "WITH b AS (UPDATE backups SET notified = true WHERE NOT notified RETURNING error) SELECT count(*) FROM b WHERE error <> ''"},
			{"backup_old", `SELECT count(*) FROM (SELECT coalesce((SELECT max(at) FROM backups WHERE error = ''),
				(SELECT applied_at FROM schema_migrations WHERE version = 5)) AS last) b
				WHERE last < now() - interval '2 days' AND NOT EXISTS (SELECT FROM notifications WHERE alert = 'backup_old' AND created_at > now() - interval '1 day')`},
		}
		if nodes {
			checks = append(checks, []struct{ name, sql string }{
				{"node_down", `WITH n AS (UPDATE nodes SET reported_down = true WHERE enabled AND NOT reported_down
					AND last_seen_at < now() - interval '1 minute' RETURNING id) SELECT count(*) FROM n`},
				{"node_up", `WITH n AS (UPDATE nodes SET reported_down = false WHERE reported_down
					AND last_seen_at > now() - interval '30 seconds' RETURNING id) SELECT count(*) FROM n`},
			}...)
		}
		for _, c := range checks {
			var n int
			if err := tx.QueryRow(ctx, c.sql).Scan(&n); err != nil {
				return err
			}
			if err := notify(ctx, tx, g, c.name, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// journalLock держат совместно все, кто пишет в журналы. Обычная блокировка таблицы мешала бы её автоочистке.
const (
	journalLock  = 0x6e6165
	writeJournal = "SELECT pg_advisory_xact_lock_shared($1)"
)

// follow передаёт f номера новых записей таблицы: больше from и не больше to. f возвращает, до какой записи дошёл.
// При ошибке записи придут снова.
func (s *Store) follow(ctx context.Context, name, table string, f func(tx pgx.Tx, from, to int64) (last int64, err error)) error {
	var from, to int64
	if err := s.pool.QueryRow(ctx, "SELECT coalesce((SELECT last_id FROM cursors WHERE name = $1), -1)", name).Scan(&from); err != nil {
		return err
	}
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Номера выдаются до фиксации. Ждём незаконченные записи, иначе они остались бы позади.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", journalLock); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT coalesce(max(id), 0) FROM "+table).Scan(&to)
	}); err != nil {
		return err
	}
	if to == from {
		return nil
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		// При первом запуске старые записи пропускаем.
		if from >= 0 && to > from {
			var err error
			if to, err = f(tx, from, to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO cursors VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET last_id = excluded.last_id", name, to)
		return err
	})
}

type Notification struct {
	ID        int64
	Alert     string
	Count     int
	CreatedAt time.Time
	SentAt    *time.Time
	Error     string
}

const notificationColumns = "id, alert, count, created_at, sent_at, error"

func (s *Store) Notifications(ctx context.Context) ([]Notification, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+notificationColumns+" FROM notifications ORDER BY id DESC LIMIT 20")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Notification])
}

// NextNotification возвращает уведомление, которое пора отправить, и токен. Если отправлять нечего, ErrNotFound.
func (s *Store) NextNotification(ctx context.Context) (n Notification, g Gotify, token string, err error) {
	if g, err = s.Gotify(ctx); err != nil {
		return n, g, "", err
	}
	if !g.Enabled {
		return n, g, "", ErrNotFound
	}
	rows, err := s.pool.Query(ctx, "SELECT "+notificationColumns+` FROM notifications
		WHERE sent_at IS NULL AND send_after <= now() AND created_at > now() - interval '1 day' ORDER BY id LIMIT 1`)
	if err != nil {
		return n, g, "", err
	}
	if n, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Notification]); err != nil {
		return n, g, "", notFound(err)
	}
	var sealed []byte
	if err = s.pool.QueryRow(ctx, "SELECT token_enc FROM gotify").Scan(&sealed); err != nil {
		return n, g, "", err
	}
	plain, err := s.box.Open(gotifyToken, sealed)
	return n, g, string(plain), err
}

// FinishNotification записывает результат. После ошибки следующая попытка будет через 10 секунд, 20, 40, дальше до 15 минут.
func (s *Store) FinishNotification(ctx context.Context, id int64, failure string) error {
	_, err := s.pool.Exec(ctx, `UPDATE notifications SET error = $2, sent_at = CASE WHEN $2 = '' THEN now() END, attempts = attempts + 1,
		send_after = now() + least(interval '15 minutes', interval '10 seconds' * power(2, least(attempts, 10))) WHERE id = $1`, id, clean(failure))
	return err
}

const logBatch = 500 // столько же в запросах LogTables

// LogRecord готов к отправке в syslog.
type LogRecord struct {
	ID      int64
	At      time.Time
	Warning bool
	Body    string // JSON
}

// LogTables перечисляет журналы, которые отправляются в syslog.
var LogTables = map[string]string{
	"auth_events": `SELECT e.id, e.at, NOT e.accepted OR e.observed, json_build_object('accepted', e.accepted, 'observed', e.observed, 'method', e.auth_method,
			'identity', e.identity, 'mac', e.mac, 'device', d.name, 'switch', host(e.switch_address), 'port', e.port, 'vlan', e.vlan_id,
			'policy', p.name, 'reason', e.reason, 'node', n.name)::text
		FROM auth_events e LEFT JOIN devices d ON d.id = e.device_id LEFT JOIN policies p ON p.id = e.policy_id LEFT JOIN nodes n ON n.id = e.node_id
		WHERE e.id > $1 AND e.id <= $2 ORDER BY e.id LIMIT 500`,
	"audit_log": `SELECT id, at, action = 'login.failed', json_build_object('admin', admin_login, 'address', host(address), 'action', action,
			'object', object, 'details', details)::text
		FROM audit_log WHERE id > $1 AND id <= $2 ORDER BY id LIMIT 500`,
}

// ForwardLog отдаёт send новые записи журнала, не больше 500 за раз. Если send вернёт ошибку, они придут снова.
func (s *Store) ForwardLog(ctx context.Context, table string, send func([]LogRecord) error) error {
	return s.follow(ctx, "syslog."+table, table, func(tx pgx.Tx, from, to int64) (int64, error) {
		rows, err := tx.Query(ctx, LogTables[table], from, to)
		if err != nil {
			return 0, err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[LogRecord])
		if err != nil || len(list) == 0 {
			return to, err
		}
		if len(list) == logBatch {
			to = list[len(list)-1].ID
		}
		return to, send(list)
	})
}

// DeleteHistory удаляет историю входов, сеансов и уведомлений старше days дней. Журнал действий остаётся.
func (s *Store) DeleteHistory(ctx context.Context, days int) error {
	for _, sql := range []string{
		"DELETE FROM auth_events WHERE id IN (SELECT id FROM auth_events WHERE at < now() - make_interval(days => $1) LIMIT 5000)",
		"DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE updated_at < now() - make_interval(days => $1) LIMIT 5000)",
		"DELETE FROM disconnects WHERE id IN (SELECT id FROM disconnects WHERE created_at < now() - make_interval(days => $1) LIMIT 5000)",
		"DELETE FROM notifications WHERE id IN (SELECT id FROM notifications WHERE created_at < now() - make_interval(days => $1) LIMIT 5000)",
	} {
		// Частями, чтобы не держать таблицу занятой.
		for {
			tag, err := s.pool.Exec(ctx, sql, days)
			if err != nil {
				return err
			}
			if tag.RowsAffected() < 5000 {
				break
			}
		}
	}
	return nil
}
