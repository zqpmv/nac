package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/zqpmv/nac/internal/access"
)

// UserError содержит код ошибки, которую можно показать человеку. Текст подставляет панель.
type UserError string

func (e UserError) Error() string { return string(e) }

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// tx выполняет изменение целиком и превращает нарушения правил базы в понятные ошибки.
func (s *Store) tx(ctx context.Context, f func(pgx.Tx) error) error {
	err := pgx.BeginFunc(ctx, s.pool, f)
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return UserError("duplicate")
		case "23503", "23001":
			return UserError("in_use")
		case "23514", "22P02", "22007", "22021":
			return UserError("invalid")
		}
	}
	return err
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// change выполняет одну команду и записывает её в журнал. Команда возвращает имя объекта.
func (s *Store) change(ctx context.Context, a Actor, action, details, sql string, args ...any) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		var object string
		if err := tx.QueryRow(ctx, sql, args...).Scan(&object); err != nil {
			return notFound(err)
		}
		return s.audit(ctx, tx, a, action, object, details)
	})
}

func checkName(name string) error {
	if name == "" || len(name) > 200 || clean(name) != name {
		return UserError("name")
	}
	return nil
}

func nullID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// ---------- VLAN, группы, общие настройки ----------

type VLAN struct {
	ID   int
	Name string
}

func (s *Store) VLANs(ctx context.Context) ([]VLAN, error) {
	rows, err := s.pool.Query(ctx, "SELECT id, name FROM vlans ORDER BY id")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[VLAN])
}

func (s *Store) AddVLAN(ctx context.Context, a Actor, v VLAN) error {
	if v.ID < 1 || v.ID > 4094 {
		return UserError("vlan_number")
	}
	if err := checkName(v.Name); err != nil {
		return err
	}
	return s.change(ctx, a, "vlan.create", "", "INSERT INTO vlans (id, name) VALUES ($1, $2) RETURNING id || ' ' || name", v.ID, v.Name)
}

func (s *Store) DeleteVLAN(ctx context.Context, a Actor, id int) error {
	return s.change(ctx, a, "vlan.delete", "", "DELETE FROM vlans WHERE id = $1 RETURNING id || ' ' || name", id)
}

type Group struct {
	ID      int64
	Name    string
	Devices int
}

func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	rows, err := s.pool.Query(ctx, `SELECT g.id, g.name, count(d.id) FROM device_groups g LEFT JOIN devices d ON d.group_id = g.id
		GROUP BY g.id ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Group])
}

func (s *Store) AddGroup(ctx context.Context, a Actor, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	return s.change(ctx, a, "group.create", "", "INSERT INTO device_groups (name) VALUES ($1) RETURNING name", name)
}

func (s *Store) DeleteGroup(ctx context.Context, a Actor, id int64) error {
	return s.change(ctx, a, "group.delete", "", "DELETE FROM device_groups WHERE id = $1 RETURNING name", id)
}

type Settings struct {
	QuarantineVLAN, ObserveVLAN int // 0: выключено
	AutoDisconnect              bool
}

func (s *Store) Settings(ctx context.Context) (out Settings, err error) {
	err = s.pool.QueryRow(ctx, "SELECT coalesce(quarantine_vlan_id, 0), coalesce(observe_vlan_id, 0), auto_disconnect FROM settings").
		Scan(&out.QuarantineVLAN, &out.ObserveVLAN, &out.AutoDisconnect)
	return out, err
}

func (s *Store) UpdateSettings(ctx context.Context, a Actor, v Settings) error {
	return s.change(ctx, a, "settings.update", fmt.Sprintf("quarantine=%d observe=%d auto_disconnect=%t", v.QuarantineVLAN, v.ObserveVLAN, v.AutoDisconnect),
		"UPDATE settings SET quarantine_vlan_id = nullif($1, 0), observe_vlan_id = nullif($2, 0), auto_disconnect = $3 RETURNING ''",
		v.QuarantineVLAN, v.ObserveVLAN, v.AutoDisconnect)
}

// ---------- Устройства ----------

type Device struct {
	ID          int64
	Method      string
	Name        string
	MAC         string
	GroupID     int64
	GroupName   string
	Note        string
	Enabled     bool
	ExpiresAt   *time.Time
	CertExpires *time.Time
}

const deviceSelect = `SELECT d.id, d.auth_method, d.name, coalesce(d.mac::text, ''), coalesce(d.group_id, 0), coalesce(g.name, ''),
		d.note, d.enabled, d.expires_at, c.not_after
	FROM devices d LEFT JOIN device_groups g ON g.id = d.group_id
	LEFT JOIN certificates c ON c.device_id = d.id AND c.revoked_at IS NULL `

type DeviceFilter struct {
	Search  string
	GroupID int64
	Page    int // с единицы
}

const PageSize = 50

// Devices возвращает страницу списка и общее число подходящих устройств.
func (s *Store) Devices(ctx context.Context, f DeviceFilter) ([]Device, int, error) {
	var q filter
	if text, mac := searchPatterns(f.Search); text != "" {
		q.add(`(d.name ILIKE ? OR d.note ILIKE ? OR replace(d.mac::text, ':', '') LIKE ?)`, text, text, mac)
	}
	if f.GroupID != 0 {
		q.add("d.group_id = ?", f.GroupID)
	}
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM devices d"+q.where(), q.args()...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, fmt.Sprintf("%s%s ORDER BY d.name, d.id LIMIT %d OFFSET %d", deviceSelect, q.where(), PageSize, (max(f.Page, 1)-1)*PageSize), q.args()...)
	if err != nil {
		return nil, 0, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Device])
	return out, total, err
}

var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// searchPatterns готовит образец для текста и образец для MAC, который можно искать с любыми разделителями.
// Для пустого запроса оба пусты.
func searchPatterns(q string) (text, mac string) {
	q = clean(strings.TrimSpace(q))
	if q == "" {
		return "", ""
	}
	if mac = macSeparators.Replace(strings.ToLower(q)); mac == "" {
		mac = "-"
	}
	return "%" + likeEscape.Replace(q) + "%", "%" + likeEscape.Replace(mac) + "%"
}

var macSeparators = strings.NewReplacer(":", "", "-", "", ".", "")

// filter собирает только нужные условия: с условиями вида «или не задано» база не может выбрать индекс.
type filter struct {
	conditions []string
	values     []any
}

// add добавляет условие. Каждый знак вопроса в нём означает очередное значение.
func (f *filter) add(condition string, values ...any) {
	for _, v := range values {
		f.values = append(f.values, v)
		condition = strings.Replace(condition, "?", "$"+strconv.Itoa(len(f.values)), 1)
	}
	f.conditions = append(f.conditions, condition)
}

func (f *filter) where() string {
	if len(f.conditions) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(f.conditions, " AND ")
}

// args добавляет режим, в котором база выбирает план под каждое значение: редкое имя и частое ищутся по-разному.
func (f *filter) args() []any { return append([]any{pgx.QueryExecModeCacheDescribe}, f.values...) }

func (s *Store) Device(ctx context.Context, id int64) (Device, error) {
	rows, err := s.pool.Query(ctx, deviceSelect+" WHERE d.id = $1", id)
	if err != nil {
		return Device{}, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Device])
	return d, notFound(err)
}

var computerRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (d *Device) normalize() error {
	d.Name = strings.TrimSpace(d.Name)
	if d.MAC != "" {
		mac, ok := access.NormalizeMAC(strings.TrimSpace(d.MAC))
		if !ok {
			return UserError("mac")
		}
		d.MAC = mac
	}
	switch d.Method {
	case access.MethodCertificate:
		d.Name = strings.ToLower(d.Name)
		if !computerRe.MatchString(d.Name) {
			return UserError("computer_name")
		}
	case access.MethodMAC:
		if d.MAC == "" {
			return UserError("mac")
		}
		if d.Name == "" {
			var parts []string
			for i := 0; i < len(d.MAC); i += 2 {
				parts = append(parts, d.MAC[i:i+2])
			}
			d.Name = strings.Join(parts, ":")
		}
	default:
		return UserError("invalid")
	}
	if len(d.Note) > 1000 {
		return UserError("invalid")
	}
	return checkName(d.Name)
}

func (d Device) describe() string {
	out := fmt.Sprintf("method=%s group=%d enabled=%t", d.Method, d.GroupID, d.Enabled)
	if d.MAC != "" {
		out += " mac=" + d.MAC
	}
	if d.ExpiresAt != nil {
		out += " expires=" + d.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (s *Store) insertDevice(ctx context.Context, tx pgx.Tx, a Actor, d Device) (id int64, err error) {
	if err := d.normalize(); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(ctx, `INSERT INTO devices (auth_method, name, mac, group_id, note, enabled, expires_at)
		VALUES ($1, $2, nullif($3, '')::text::macaddr, $4, $5, $6, $7) RETURNING id`,
		d.Method, d.Name, d.MAC, nullID(d.GroupID), d.Note, d.Enabled, d.ExpiresAt).Scan(&id); err != nil {
		return 0, err
	}
	return id, s.audit(ctx, tx, a, "device.create", d.Name, d.describe())
}

func (s *Store) CreateDevice(ctx context.Context, a Actor, d Device) (id int64, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		id, err = s.insertDevice(ctx, tx, a, d)
		return err
	})
	return id, err
}

// UpdateDevice меняет всё, кроме способа входа. Имя компьютера тоже постоянно: оно записано в сертификате.
func (s *Store) UpdateDevice(ctx context.Context, a Actor, d Device) error {
	old, err := s.Device(ctx, d.ID)
	if err != nil {
		return err
	}
	d.Method = old.Method
	if d.Method == access.MethodCertificate {
		d.Name = old.Name
	}
	if err := d.normalize(); err != nil {
		return err
	}
	return s.change(ctx, a, "device.update", d.describe(), `UPDATE devices SET name = $2, mac = nullif($3, '')::text::macaddr, group_id = $4,
			note = $5, enabled = $6, expires_at = $7, updated_at = now() WHERE id = $1 RETURNING name`,
		d.ID, d.Name, d.MAC, nullID(d.GroupID), d.Note, d.Enabled, d.ExpiresAt)
}

func (s *Store) DeleteDevice(ctx context.Context, a Actor, id int64) error {
	return s.change(ctx, a, "device.delete", "", "DELETE FROM devices WHERE id = $1 RETURNING name", id)
}

// ---------- CSV ----------

var csvHeader = []string{"method", "name", "mac", "group", "note", "enabled", "expires_at"}

const maxImport = 10_000

// ImportError указывает строку файла, на которой импорт остановился.
type ImportError struct {
	Line int
	Err  UserError
}

func (e ImportError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Err) }

// ImportDevices добавляет устройства из CSV: либо все, либо ни одного. Недостающие группы создаёт.
func (s *Store) ImportDevices(ctx context.Context, a Actor, r io.Reader) (count int, err error) {
	br := bufio.NewReader(r)
	if head, _ := br.Peek(3); string(head) == "\ufeff" {
		br.Discard(3)
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	// Excel в русской локали сохраняет CSV с точкой с запятой.
	head, _ := br.Peek(500)
	if first, _, _ := bytes.Cut(head, []byte("\n")); bytes.Contains(first, []byte(";")) {
		cr.Comma = ';'
	}
	header, err := cr.Read()
	if err != nil {
		return 0, ImportError{1, "csv_format"}
	}
	column := map[string]int{}
	for i, h := range header {
		column[strings.ToLower(strings.TrimSpace(h))] = i
	}
	if _, ok := column["method"]; !ok {
		return 0, ImportError{1, "csv_format"}
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		groups := map[string]int64{}
		for {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				var pe *csv.ParseError
				if errors.As(err, &pe) {
					return ImportError{pe.Line, "csv_format"}
				}
				return err
			}
			line, _ := cr.FieldPos(0)
			if count++; count > maxImport {
				return ImportError{line, "csv_too_long"}
			}
			get := func(name string) string {
				if i, ok := column[name]; ok && i < len(rec) {
					return unguard(strings.TrimSpace(rec[i]))
				}
				return ""
			}
			d := Device{Method: get("method"), Name: get("name"), MAC: get("mac"), Note: get("note")}
			switch strings.ToLower(get("enabled")) {
			case "", "true", "1", "yes":
				d.Enabled = true
			case "false", "0", "no":
			default:
				return ImportError{line, "invalid"}
			}
			if v := get("expires_at"); v != "" {
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					return ImportError{line, "csv_date"}
				}
				d.ExpiresAt = &t
			}
			if name := get("group"); name != "" {
				if groups[name] == 0 {
					if err := checkName(name); err != nil {
						return importError(line, err)
					}
					var id int64
					if err := tx.QueryRow(ctx, `INSERT INTO device_groups (name) VALUES ($1)
						ON CONFLICT (name) DO UPDATE SET name = excluded.name RETURNING id`, name).Scan(&id); err != nil {
						return err
					}
					groups[name] = id
				}
				d.GroupID = groups[name]
			}
			if _, err := s.insertDevice(ctx, tx, a, d); err != nil {
				return importError(line, err)
			}
		}
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

func importError(line int, err error) error {
	var ue UserError
	if errors.As(err, &ue) {
		return ImportError{line, ue}
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return ImportError{line, "duplicate"}
	}
	return err
}

// guard не даёт Excel выполнить значение как формулу, unguard убирает эту защиту при импорте.
func guard(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func unguard(v string) string {
	if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@", rune(v[1])) {
		return v[1:]
	}
	return v
}

// ExportDevices пишет все устройства в том же формате, который принимает импорт.
func (s *Store) ExportDevices(ctx context.Context, w io.Writer) error {
	rows, err := s.pool.Query(ctx, deviceSelect+" ORDER BY d.name, d.id")
	if err != nil {
		return err
	}
	devices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Device])
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.Write(csvHeader)
	for _, d := range devices {
		expires := ""
		if d.ExpiresAt != nil {
			expires = d.ExpiresAt.UTC().Format(time.RFC3339)
		}
		cw.Write([]string{d.Method, guard(d.Name), d.MAC, guard(d.GroupName), guard(d.Note), strconv.FormatBool(d.Enabled), expires})
	}
	cw.Flush()
	return cw.Error()
}

// ---------- Коммутаторы ----------

type Switch struct {
	ID                          int64
	Name                        string
	Address                     netip.Addr
	RequireMessageAuthenticator bool
	Enabled                     bool
	Platform                    string
	LastSeen                    *time.Time // последний запрос доступа с этого коммутатора
}

const (
	PlatformHuaweiV200 = "huawei-v200" // VRP5: S5735-L, S5735-S и другие без -V2
	PlatformHuaweiV600 = "huawei-v600" // YunShan OS: CloudEngine S5735-L-V2 и новее
	PlatformOther      = "other"
)

var Platforms = []string{PlatformHuaweiV200, PlatformHuaweiV600, PlatformOther}

const switchSelect = `SELECT id, name, address, require_message_authenticator, enabled, platform,
		(SELECT max(at) FROM auth_events WHERE switch_address = switches.address) FROM switches `

func (s *Store) Switches(ctx context.Context) ([]Switch, error) {
	rows, err := s.pool.Query(ctx, switchSelect+"ORDER BY name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Switch])
}

func (s *Store) Switch(ctx context.Context, id int64) (Switch, error) {
	rows, err := s.pool.Query(ctx, switchSelect+"WHERE id = $1", id)
	if err != nil {
		return Switch{}, err
	}
	sw, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Switch])
	return sw, notFound(err)
}

func (sw Switch) describe() string {
	return fmt.Sprintf("address=%s platform=%s message_authenticator=%t enabled=%t", sw.Address, sw.Platform, sw.RequireMessageAuthenticator, sw.Enabled)
}

func (sw *Switch) normalize() error {
	if !sw.Address.IsValid() || sw.Address.Zone() != "" {
		return UserError("address")
	}
	sw.Address = sw.Address.Unmap()
	if !slices.Contains(Platforms, sw.Platform) {
		return UserError("platform")
	}
	return checkName(sw.Name)
}

// Секрет попадает в настройки FreeRADIUS и в команды коммутатора, поэтому набор символов ограничен.
var secretRe = regexp.MustCompile(`^[A-Za-z0-9._-]{16,64}$`)

// CreateSwitch заводит коммутатор. Пустой secret означает «придумать случайный».
func (s *Store) CreateSwitch(ctx context.Context, a Actor, sw Switch, secret string) (id int64, err error) {
	if secret == "" {
		secret = randomHex(16)
	}
	if !secretRe.MatchString(secret) {
		return 0, UserError("radius_secret")
	}
	if err := sw.normalize(); err != nil {
		return 0, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO switches (name, address, secret_enc, require_message_authenticator, enabled, platform)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			sw.Name, sw.Address, s.box.Seal(switchSecret, []byte(secret)), sw.RequireMessageAuthenticator, sw.Enabled, sw.Platform).Scan(&id); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "switch.create", sw.Name, sw.describe())
	})
	return id, err
}

// UpdateSwitch меняет коммутатор. Пустой secret оставляет прежний.
func (s *Store) UpdateSwitch(ctx context.Context, a Actor, sw Switch, secret string) error {
	if err := sw.normalize(); err != nil {
		return err
	}
	var sealed []byte
	details := sw.describe()
	if secret != "" {
		if !secretRe.MatchString(secret) {
			return UserError("radius_secret")
		}
		sealed = s.box.Seal(switchSecret, []byte(secret))
		details += " new_secret=true"
	}
	return s.change(ctx, a, "switch.update", details, `UPDATE switches SET name = $2, address = $3, require_message_authenticator = $4, enabled = $5,
			secret_enc = coalesce($6, secret_enc), platform = $7, updated_at = now() WHERE id = $1 RETURNING name`,
		sw.ID, sw.Name, sw.Address, sw.RequireMessageAuthenticator, sw.Enabled, sealed, sw.Platform)
}

func (s *Store) DeleteSwitch(ctx context.Context, a Actor, id int64) error {
	return s.change(ctx, a, "switch.delete", "", "DELETE FROM switches WHERE id = $1 RETURNING name", id)
}

// RevealSwitchSecret показывает ключ RADIUS и отмечает это в журнале.
func (s *Store) RevealSwitchSecret(ctx context.Context, a Actor, id int64) (secret string, err error) {
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var name string
		var sealed []byte
		if err := tx.QueryRow(ctx, "SELECT name, secret_enc FROM switches WHERE id = $1", id).Scan(&name, &sealed); err != nil {
			return notFound(err)
		}
		plain, err := s.box.Open(switchSecret, sealed)
		if err != nil {
			return err
		}
		secret = string(plain)
		return s.audit(ctx, tx, a, "switch.reveal_secret", name, "")
	})
	return secret, err
}

// ---------- Политики ----------

type Policy struct {
	ID         int64
	Name       string
	Enabled    bool
	GroupID    int64
	GroupName  string
	SwitchID   int64
	SwitchName string
	Port       string
	Weekdays   []int
	From, To   string // ЧЧ:ММ
	VLAN       int    // 0: отказ
	VLANName   string
}

const policySelect = `SELECT p.id, p.name, p.enabled, coalesce(p.group_id, 0), coalesce(g.name, ''), coalesce(p.switch_id, 0), coalesce(s.name, ''),
		coalesce(p.port, ''), coalesce(p.weekdays, '{}')::int[], coalesce(to_char(p.time_from, 'HH24:MI'), ''), coalesce(to_char(p.time_to, 'HH24:MI'), ''),
		coalesce(p.vlan_id, 0), coalesce(v.name, '')
	FROM policies p LEFT JOIN device_groups g ON g.id = p.group_id LEFT JOIN switches s ON s.id = p.switch_id LEFT JOIN vlans v ON v.id = p.vlan_id `

// Policies возвращает политики в порядке проверки.
func (s *Store) Policies(ctx context.Context) ([]Policy, error) {
	rows, err := s.pool.Query(ctx, policySelect+"ORDER BY p.priority")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Policy])
}

func (s *Store) Policy(ctx context.Context, id int64) (Policy, error) {
	rows, err := s.pool.Query(ctx, policySelect+"WHERE p.id = $1", id)
	if err != nil {
		return Policy{}, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Policy])
	return p, notFound(err)
}

func (p Policy) check() error {
	if err := checkName(p.Name); err != nil {
		return err
	}
	if (p.From == "") != (p.To == "") || p.From != "" && p.From == p.To {
		return UserError("hours")
	}
	for _, v := range []string{p.From, p.To} {
		if _, err := time.Parse("15:04", v); v != "" && err != nil {
			return UserError("hours")
		}
	}
	if len(p.Port) > 200 || clean(p.Port) != p.Port {
		return UserError("invalid")
	}
	return nil
}

func (p Policy) describe() string {
	return fmt.Sprintf("group=%d switch=%d port=%q weekdays=%v hours=%s-%s vlan=%d enabled=%t", p.GroupID, p.SwitchID, p.Port, p.Weekdays, p.From, p.To, p.VLAN, p.Enabled)
}

func (p Policy) args() []any {
	action := "allow"
	if p.VLAN == 0 {
		action = "deny"
	}
	weekdays := p.Weekdays
	if len(weekdays) == 0 {
		weekdays = nil
	}
	return []any{p.Name, p.Enabled, nullID(p.GroupID), nullID(p.SwitchID), p.Port, weekdays, p.From, p.To, action, nullID(int64(p.VLAN))}
}

// CreatePolicy добавляет политику в конец списка.
func (s *Store) CreatePolicy(ctx context.Context, a Actor, p Policy) error {
	if err := p.check(); err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE policies IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policies (priority, name, enabled, group_id, switch_id, port, weekdays, time_from, time_to, action, vlan_id)
			SELECT coalesce(max(priority), 0) + 10, $1, $2, $3::bigint, $4::bigint, nullif($5, ''), $6::int[]::smallint[], nullif($7, '')::text::time,
				nullif($8, '')::text::time, $9, $10::bigint::integer FROM policies`, p.args()...); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "policy.create", p.Name, p.describe())
	})
}

func (s *Store) UpdatePolicy(ctx context.Context, a Actor, p Policy) error {
	if err := p.check(); err != nil {
		return err
	}
	return s.change(ctx, a, "policy.update", p.describe(), `UPDATE policies SET name = $1, enabled = $2, group_id = $3::bigint, switch_id = $4::bigint,
			port = nullif($5, ''), weekdays = $6::int[]::smallint[], time_from = nullif($7, '')::text::time, time_to = nullif($8, '')::text::time,
			action = $9, vlan_id = $10::bigint::integer, updated_at = now() WHERE id = $11 RETURNING name`, append(p.args(), p.ID)...)
}

func (s *Store) DeletePolicy(ctx context.Context, a Actor, id int64) error {
	return s.change(ctx, a, "policy.delete", "", "DELETE FROM policies WHERE id = $1 RETURNING name", id)
}

// MovePolicy меняет политику местами с соседней.
func (s *Store) MovePolicy(ctx context.Context, a Actor, id int64, up bool) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE policies IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		var name string
		var priority int
		if err := tx.QueryRow(ctx, "SELECT name, priority FROM policies WHERE id = $1", id).Scan(&name, &priority); err != nil {
			return notFound(err)
		}
		query, details := "SELECT id, priority FROM policies WHERE priority > $1 ORDER BY priority LIMIT 1", "down"
		if up {
			query, details = "SELECT id, priority FROM policies WHERE priority < $1 ORDER BY priority DESC LIMIT 1", "up"
		}
		var other int64
		var otherPriority int
		err := tx.QueryRow(ctx, query, priority).Scan(&other, &otherPriority)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // уже с краю
		}
		if err != nil {
			return err
		}
		// Номер уникален, поэтому меняем через свободный.
		for _, step := range [][2]int64{{id, int64(1<<31 - 1)}, {other, int64(priority)}, {id, int64(otherPriority)}} {
			if _, err := tx.Exec(ctx, "UPDATE policies SET priority = $2 WHERE id = $1", step[0], step[1]); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, a, "policy.move", name, details)
	})
}

// ---------- История и сводка ----------

type HistoryFilter struct {
	Search string
	Result string // "", accepted, denied, observed
	Before int64  // показать записи старше этой
}

type HistoryEvent struct {
	ID         int64
	At         time.Time
	Accepted   bool
	Observed   bool
	Method     string
	Identity   string
	MAC        string
	DeviceID   int64
	DeviceName string
	PolicyName string
	Switch     string
	Port       string
	VLAN       int
	Reason     string
}

const historySelect = `SELECT e.id, e.at, e.accepted, e.observed, e.auth_method, e.identity, coalesce(e.mac::text, ''),
			coalesce(e.device_id, 0), coalesce(d.name, ''), coalesce(p.name, ''), coalesce(s.name, host(e.switch_address), ''), e.port,
			coalesce(e.vlan_id, 0), e.reason
		FROM auth_events e LEFT JOIN devices d ON d.id = e.device_id LEFT JOIN policies p ON p.id = e.policy_id
			LEFT JOIN switches s ON s.address = e.switch_address `

// History возвращает записи от новых к старым. more сообщает, что есть ещё.
func (s *Store) History(ctx context.Context, f HistoryFilter) (out []HistoryEvent, more bool, err error) {
	var q filter
	if text, mac := searchPatterns(f.Search); text != "" {
		// Номера устройств и адреса коммутаторов ищем заранее: зная их число, база верно выбирает между индексами
		// и чтением с конца.
		var devices []int64
		var switches []netip.Addr
		if err := s.pool.QueryRow(ctx, `SELECT ARRAY(SELECT id FROM devices WHERE name ILIKE $1), ARRAY(SELECT address FROM switches WHERE name ILIKE $1)`,
			text).Scan(&devices, &switches); err != nil {
			return nil, false, err
		}
		match, values := "e.identity ILIKE ? OR replace(e.mac::text, ':', '') LIKE ?", []any{text, mac}
		if len(devices) > 0 {
			match, values = match+" OR e.device_id = ANY(?)", append(values, devices)
		}
		if len(switches) > 0 {
			match, values = match+" OR e.switch_address = ANY(?)", append(values, switches)
		}
		q.add("("+match+")", values...)
	}
	switch f.Result {
	case "accepted":
		q.add("e.accepted AND NOT e.observed")
	case "denied":
		q.add("NOT e.accepted")
	case "observed":
		q.add("e.observed")
	}
	if f.Before != 0 {
		q.add("e.id < ?", f.Before)
	}
	rows, err := s.pool.Query(ctx, historySelect+q.where()+" ORDER BY e.id DESC LIMIT "+strconv.Itoa(PageSize+1), q.args()...)
	if err != nil {
		return nil, false, err
	}
	out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[HistoryEvent])
	if len(out) > PageSize {
		out, more = out[:PageSize], true
	}
	return out, more, err
}

// DeviceHistory возвращает последние входы устройства, в том числе с его MAC-адресом до того, как его завели.
func (s *Store) DeviceHistory(ctx context.Context, device int64, limit int) ([]HistoryEvent, error) {
	rows, err := s.pool.Query(ctx, historySelect+`WHERE e.id = ANY(ARRAY(
			(SELECT id FROM auth_events WHERE device_id = $1 ORDER BY id DESC LIMIT $2) UNION
			(SELECT id FROM auth_events WHERE mac = (SELECT mac FROM devices WHERE id = $1) ORDER BY at DESC LIMIT $2)))
		ORDER BY e.id DESC LIMIT $2`, device, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[HistoryEvent])
}

type AuditRecord struct {
	ID      int64
	At      time.Time
	Login   string
	Address string
	Action  string
	Object  string
	Details string
}

func (s *Store) Audit(ctx context.Context, before int64) (out []AuditRecord, more bool, err error) {
	rows, err := s.pool.Query(ctx, `SELECT id, at, admin_login, coalesce(host(address), ''), action, object, details FROM audit_log
		WHERE $1 = 0 OR id < $1 ORDER BY id DESC LIMIT $2`, before, PageSize+1)
	if err != nil {
		return nil, false, err
	}
	out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AuditRecord])
	if len(out) > PageSize {
		out, more = out[:PageSize], true
	}
	return out, more, err
}

type Node struct {
	ID       int64
	Name     string
	Enabled  bool
	LastSeen *time.Time
	Online   bool
}

type UnknownDevice struct {
	MAC      string
	Switch   string
	Port     string
	LastSeen time.Time
}

type ExpiringCertificate struct {
	DeviceID int64
	Name     string
	Expires  time.Time
}

// HourCount считает входы за один час.
type HourCount struct {
	At                         time.Time
	Accepted, Observed, Denied int
}

func (h HourCount) Total() int { return h.Accepted + h.Observed + h.Denied }

// SetupSteps отмечает, что уже сделано после установки.
type SetupSteps struct {
	VLAN, Switch, Device, Policy, Connected bool
}

func (s SetupSteps) Done() bool { return s.VLAN && s.Switch && s.Device && s.Policy && s.Connected }

type Overview struct {
	Devices, Online, Accepted, Denied, Observed int // входы за сутки
	Nodes                                       []Node
	Unknown                                     []UnknownDevice
	Expiring                                    []ExpiringCertificate
	Hours                                       []HourCount // последние 24 часа, текущий последним
	Steps                                       SetupSteps
}

func (s *Store) Overview(ctx context.Context) (out Overview, err error) {
	if err = s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM sessions x WHERE NOT (`+endedSQL+`)), count(*) FILTER (WHERE accepted AND NOT observed),
			count(*) FILTER (WHERE NOT accepted), count(*) FILTER (WHERE observed)
		FROM auth_events WHERE at > now() - interval '24 hours'`).Scan(&out.Devices, &out.Online, &out.Accepted, &out.Denied, &out.Observed); err != nil {
		return out, err
	}
	if err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vlans), EXISTS (SELECT FROM switches), EXISTS (SELECT FROM devices),
			EXISTS (SELECT FROM policies WHERE enabled), EXISTS (SELECT FROM auth_events WHERE accepted)`).Scan(
		&out.Steps.VLAN, &out.Steps.Switch, &out.Steps.Device, &out.Steps.Policy, &out.Steps.Connected); err != nil {
		return out, err
	}
	if out.Nodes, err = s.Nodes(ctx); err != nil {
		return out, err
	}
	hours, err := s.pool.Query(ctx, `SELECT h, count(e.at) FILTER (WHERE e.accepted AND NOT e.observed), count(e.at) FILTER (WHERE e.observed),
			count(e.at) FILTER (WHERE NOT e.accepted)
		FROM generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') h
		LEFT JOIN auth_events e ON e.at >= h AND e.at < h + interval '1 hour' AND e.at >= date_trunc('hour', now()) - interval '23 hours'
		GROUP BY h ORDER BY h`)
	if err != nil {
		return out, err
	}
	if out.Hours, err = pgx.CollectRows(hours, pgx.RowToStructByPos[HourCount]); err != nil {
		return out, err
	}
	// Незнакомые устройства за неделю, которые так и не завели.
	rows, err := s.pool.Query(ctx, `SELECT * FROM (
			SELECT DISTINCT ON (e.mac) e.mac::text, coalesce(s.name, host(e.switch_address), ''), e.port, e.at
			FROM auth_events e LEFT JOIN switches s ON s.address = e.switch_address
			WHERE e.reason IN ('unknown_device', 'quarantine') AND e.auth_method = 'mac' AND e.mac IS NOT NULL
				AND e.at > now() - interval '7 days' AND NOT EXISTS (SELECT FROM devices d WHERE d.mac = e.mac)
			ORDER BY e.mac, e.at DESC) u ORDER BY at DESC LIMIT 20`)
	if err != nil {
		return out, err
	}
	if out.Unknown, err = pgx.CollectRows(rows, pgx.RowToStructByPos[UnknownDevice]); err != nil {
		return out, err
	}
	rows, err = s.pool.Query(ctx, `SELECT d.id, d.name, c.not_after FROM certificates c JOIN devices d ON d.id = c.device_id
		WHERE c.revoked_at IS NULL AND d.enabled AND c.not_after < now() + interval '30 days' ORDER BY c.not_after LIMIT 20`)
	if err != nil {
		return out, err
	}
	out.Expiring, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ExpiringCertificate])
	return out, err
}
