package store

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zqpmv/nac/internal/access"
)

// Record содержит одно из сообщений узла.
type Record struct {
	Event      *Event         `json:"event,omitempty"`
	Session    *SessionUpdate `json:"session,omitempty"`
	Disconnect *Disconnect    `json:"disconnect,omitempty"`
}

const (
	StatusStart  = "start"
	StatusUpdate = "update"
	StatusStop   = "stop"
	StatusReset  = "reset" // коммутатор перезагрузился или выключил учёт, все его сеансы закончились
)

// SessionUpdate приходит от коммутатора при начале и конце сеанса и каждые несколько минут между ними.
type SessionUpdate struct {
	At       time.Time  `json:"at"`
	Status   string     `json:"status"`
	Switch   netip.Addr `json:"switch"`
	ID       string     `json:"id"` // Acct-Session-Id
	MAC      string     `json:"mac"`
	Identity string     `json:"identity"`
	Port     string     `json:"port"`
	IP       string     `json:"ip"`
	Seconds  int64      `json:"seconds"`
	BytesIn  int64      `json:"bytes_in"`
	BytesOut int64      `json:"bytes_out"`
	Cause    string     `json:"cause"`
}

// Disconnect описывает запрос на отключение и его результат.
type Disconnect struct {
	ID     string     `json:"id"` // UUID
	At     time.Time  `json:"at"`
	Switch netip.Addr `json:"switch"`
	MAC    string     `json:"mac"` // 12 символов без разделителей
	Kind   string     `json:"kind"`
	Result string     `json:"result"`
}

// SaveRecords сохраняет сообщения узла. Повторно присланные ничего не меняют.
func (s *Store) SaveRecords(ctx context.Context, nodeID int64, records []Record) error {
	batch := &pgx.Batch{}
	batch.Queue(writeJournal, journalLock)
	for _, r := range records {
		switch {
		case r.Event != nil:
			queueEvent(batch, nodeID, *r.Event)
		case r.Session != nil:
			queueSession(batch, nodeID, *r.Session)
		case r.Disconnect != nil:
			d := *r.Disconnect
			mac, ok := access.NormalizeMAC(d.MAC)
			if !ok {
				continue
			}
			batch.Queue(`INSERT INTO disconnects AS d (id, created_at, switch_address, mac, kind, node_id, claimed_at, result)
				VALUES ($1, $2, $3, $4::text::macaddr, $5, $6, $2, $7)
				ON CONFLICT (id) DO UPDATE SET result = excluded.result, node_id = excluded.node_id WHERE d.result = ''`,
				d.ID, d.At, d.Switch, mac, d.Kind, nodeID, clean(d.Result))
		}
	}
	return s.pool.SendBatch(ctx, batch).Close()
}

// lastAccess берёт устройство и VLAN из последнего разрешённого входа: в данных учёта их нет.
func lastAccess(column string) string {
	return "SELECT " + column + ` FROM auth_events WHERE mac = $4::text::macaddr AND switch_address = $1 AND accepted
		AND at <= coalesce($12, now()) ORDER BY at DESC LIMIT 1`
}

func queueSession(batch *pgx.Batch, nodeID int64, u SessionUpdate) {
	if u.Status == StatusReset {
		batch.Queue(`UPDATE sessions SET ended_at = greatest($2, started_at), end_cause = 'NAS-Reboot'
			WHERE switch_address = $1 AND ended_at IS NULL AND updated_at <= $2`, u.Switch, u.At)
		return
	}
	var mac *string
	if m, ok := access.NormalizeMAC(u.MAC); ok {
		mac = &m
	}
	var ip *netip.Addr
	if a, err := netip.ParseAddr(u.IP); err == nil && !a.IsUnspecified() {
		a = a.Unmap().WithZone("")
		ip = &a
	}
	var ended *time.Time
	if u.Status == StatusStop {
		ended = &u.At
	}
	started := u.At.Add(-time.Duration(max(u.Seconds, 0)) * time.Second)
	if u.Status == StatusStart {
		// Конец прошлого сеанса мог потеряться по дороге.
		batch.Queue(`UPDATE sessions SET ended_at = greatest($3, started_at), end_cause = 'Lost-Stop'
			WHERE switch_address = $1 AND mac = $2::text::macaddr AND ended_at IS NULL AND updated_at <= $3 AND acct_session_id <> $4`,
			u.Switch, mac, u.At, clean(u.ID))
	}
	batch.Queue(`INSERT INTO sessions AS s (switch_address, acct_session_id, node_id, mac, identity, port, ip, bytes_in, bytes_out,
			started_at, updated_at, ended_at, end_cause, device_id, vlan_id)
		VALUES ($1, $2, $3, $4::text::macaddr, $5, $6, $7, $8, $9, $10, $11, $12, $13, (`+lastAccess("device_id")+`), (`+lastAccess("vlan_id")+`))
		ON CONFLICT (switch_address, acct_session_id) DO UPDATE SET node_id = excluded.node_id, ip = coalesce(excluded.ip, s.ip),
			bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, updated_at = excluded.updated_at,
			started_at = CASE WHEN excluded.started_at > s.ended_at THEN excluded.started_at ELSE s.started_at END,
			ended_at = excluded.ended_at, end_cause = excluded.end_cause, vlan_id = coalesce(excluded.vlan_id, s.vlan_id),
			device_id = CASE WHEN excluded.vlan_id IS NULL THEN s.device_id ELSE excluded.device_id END
		-- Опоздавшее сообщение не открывает законченный сеанс, а новый сеанс с тем же номером открывает.
		WHERE s.updated_at <= excluded.updated_at
			AND (s.ended_at IS NULL OR s.end_cause = 'Lost-Stop' OR excluded.started_at > s.ended_at)`,
		u.Switch, clean(u.ID), nodeID, mac, clean(u.Identity), clean(u.Port), ip, max(u.BytesIn, 0), max(u.BytesOut, 0),
		started, u.At, ended, clean(u.Cause))
}

// Столько можно ждать узел, прежде чем считать, что он запрос не заберёт.
const commandLifetime = "1 minute"

// ClaimDisconnects отдаёт узлу запросы администраторов. Каждый достаётся одному узлу.
func (s *Store) ClaimDisconnects(ctx context.Context, nodeID int64) ([]Disconnect, error) {
	rows, err := s.pool.Query(ctx, `UPDATE disconnects SET node_id = $1, claimed_at = now() WHERE id IN (
			SELECT id FROM disconnects WHERE claimed_at IS NULL AND created_at > now() - $2::text::interval
			ORDER BY created_at LIMIT 100 FOR UPDATE SKIP LOCKED)
		RETURNING id::text, created_at, switch_address, replace(mac::text, ':', ''), kind, result`, nodeID, commandLifetime)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Disconnect])
}

type ActiveSession struct {
	ID         int64
	Switch     string
	SwitchID   int64
	Platform   string
	Port       string
	MAC        string
	Identity   string
	DeviceID   int64
	DeviceName string
	IP         string
	VLAN       int
	BytesIn    int64
	BytesOut   int64
	StartedAt  time.Time
	UpdatedAt  time.Time
	EndedAt    *time.Time
	EndCause   string
}

const sessionSelect = `SELECT x.id, coalesce(sw.name, host(x.switch_address)), coalesce(sw.id, 0), coalesce(sw.platform, 'other'), x.port,
		coalesce(x.mac::text, ''), x.identity, coalesce(d.id, 0), coalesce(d.name, ''), coalesce(host(x.ip), ''), coalesce(x.vlan_id, 0),
		x.bytes_in, x.bytes_out, x.started_at, x.updated_at, x.ended_at, x.end_cause
	FROM sessions x LEFT JOIN switches sw ON sw.address = x.switch_address LEFT JOIN devices d ON d.id = x.device_id`

// Коммутатор присылает данные каждые 10 минут. Если их нет дольше, сеанс считается законченным.
const endedSQL = "x.ended_at IS NOT NULL OR x.updated_at < now() - interval '35 minutes'"

type SessionFilter struct {
	Search   string
	DeviceID int64 // 0: все устройства
	Ended    bool
	Before   int64
}

// DeviceSessions возвращает сеансы от новых к старым.
func (s *Store) DeviceSessions(ctx context.Context, f SessionFilter) (out []ActiveSession, more bool, err error) {
	var q filter
	if f.Ended {
		q.add("(" + endedSQL + ")")
	} else {
		q.add("x.ended_at IS NULL AND NOT (" + endedSQL + ")") // первое условие подсказывает базе индекс
	}
	if f.Before != 0 {
		q.add("x.id < ?", f.Before)
	}
	if f.DeviceID != 0 {
		q.add("x.device_id = ?", f.DeviceID)
	}
	if text, mac := searchPatterns(f.Search); text != "" {
		q.add(`(x.identity ILIKE ? OR d.name ILIKE ? OR sw.name ILIKE ? OR host(x.ip) LIKE ? OR replace(x.mac::text, ':', '') LIKE ?)`, text, text, text, text, mac)
	}
	rows, err := s.pool.Query(ctx, sessionSelect+q.where()+" ORDER BY x.id DESC LIMIT "+strconv.Itoa(PageSize+1), q.args()...)
	if err != nil {
		return nil, false, err
	}
	out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ActiveSession])
	if len(out) > PageSize {
		out, more = out[:PageSize], true
	}
	return out, more, err
}

// RequestDisconnect ставит запрос в очередь. Узел заберёт его через пару секунд.
func (s *Store) RequestDisconnect(ctx context.Context, a Actor, session int64, kind string) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var object string
		err := tx.QueryRow(ctx, `INSERT INTO disconnects (switch_address, mac, kind, admin_login)
			SELECT x.switch_address, x.mac, $2, $3 FROM sessions x JOIN switches sw ON sw.address = x.switch_address
			WHERE x.id = $1 AND x.ended_at IS NULL AND x.mac IS NOT NULL AND ($2 <> 'bounce' OR sw.platform <> 'other')
			RETURNING mac::text`, session, kind, a.Login).Scan(&object)
		if errors.Is(err, pgx.ErrNoRows) {
			return UserError("session_gone")
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "session."+kind, object, "")
	})
}

type DisconnectRecord struct {
	At     time.Time
	Switch string
	MAC    string
	Kind   string
	Admin  string // пусто: узел сделал это сам
	Result string
}

// Disconnects возвращает последние запросы на отключение. switchID 0: со всех коммутаторов.
func (s *Store) Disconnects(ctx context.Context, switchID int64, limit int) ([]DisconnectRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.created_at, coalesce(sw.name, host(d.switch_address)), d.mac::text, d.kind, d.admin_login,
			CASE WHEN d.result <> '' THEN d.result WHEN d.created_at > now() - $2::text::interval THEN 'waiting' ELSE 'no_node' END
		FROM disconnects d LEFT JOIN switches sw ON sw.address = d.switch_address
		WHERE $1 = 0 OR sw.id = $1 ORDER BY d.created_at DESC LIMIT $3`, switchID, commandLifetime, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DisconnectRecord])
}
