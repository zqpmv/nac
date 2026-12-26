package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zqpmv/nac/internal/auth"
)

type Role string

const (
	RoleOwner    Role = "owner"    // всё, включая администраторов
	RoleAdmin    Role = "admin"    // настройки сети и устройства
	RoleOperator Role = "operator" // только устройства
	RoleAuditor  Role = "auditor"  // только чтение
)

var Roles = []Role{RoleOwner, RoleAdmin, RoleOperator, RoleAuditor}

type Admin struct {
	ID                 int64
	Login              string
	Role               Role
	Language           string
	Enabled            bool
	MustChangePassword bool
	HasTOTP            bool
	CreatedAt          time.Time
}

const adminColumns = "a.id, a.login, a.role, a.language, a.enabled, a.must_change_password, a.totp_enc IS NOT NULL, a.created_at"

func (a *Admin) fields() []any {
	return []any{&a.ID, &a.Login, &a.Role, &a.Language, &a.Enabled, &a.MustChangePassword, &a.HasTOTP, &a.CreatedAt}
}

// Actor отвечает на вопрос «кто и откуда» в журнале действий.
type Actor struct {
	ID      int64
	Login   string
	Address netip.Addr
}

// CLI действует от имени того, у кого есть доступ к серверу.
var CLI = Actor{Login: "(command line)"}

func (s *Store) audit(ctx context.Context, tx pgx.Tx, a Actor, action, object, details string) error {
	var id *int64
	if a.ID != 0 {
		id = &a.ID
	}
	var address *netip.Addr
	if a.Address.IsValid() {
		address = &a.Address
	}
	if _, err := tx.Exec(ctx, writeJournal, journalLock); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "INSERT INTO audit_log (admin_id, admin_login, address, action, object, details) VALUES ($1, $2, $3, $4, $5, $6)",
		id, a.Login, address, action, object, details)
	return err
}

var loginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func NormalizeLogin(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ---------- Первый запуск ----------

// SetupCode нужен, чтобы первого владельца создал тот, у кого есть доступ к серверу.
func (s *Store) SetupCode() string { return s.setupCode }

func setupCode(masterKey string) string {
	mac := hmac.New(sha256.New, []byte(masterKey))
	mac.Write([]byte("setup-code"))
	return fmt.Sprintf("%x", mac.Sum(nil)[:10])
}

func (s *Store) NeedsSetup(ctx context.Context) (bool, error) {
	var empty bool
	err := s.pool.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM admins)").Scan(&empty)
	return empty, err
}

func (s *Store) CreateFirstOwner(ctx context.Context, address netip.Addr, code, login, password string) error {
	if !hmac.Equal([]byte(strings.TrimSpace(code)), []byte(s.setupCode)) {
		return UserError("setup_code")
	}
	if err := checkCredentials(login, password); err != nil {
		return err
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE admins IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO admins (login, password_hash, role)
			SELECT $1, $2, 'owner' WHERE NOT EXISTS (SELECT FROM admins)`, login, auth.HashPassword(password))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return UserError("setup_done")
		}
		return s.audit(ctx, tx, Actor{Login: login, Address: address}, "admin.create", login, "owner")
	})
}

func checkCredentials(login, password string) error {
	if !loginRe.MatchString(login) {
		return UserError("login_format")
	}
	if !auth.PasswordOK(password) {
		return UserError("password_length")
	}
	return nil
}

// ---------- Вход ----------

const (
	sessionLifetime = 12 * time.Hour
	sessionIdle     = time.Hour
	pendingLifetime = 10 * time.Minute // от пароля до одноразового кода
)

// failureKeys задаёт, сколько ошибок допустимо для каждого ключа, прежде чем начнутся паузы.
func failureKeys(login string, address netip.Addr) map[string]int {
	return map[string]int{
		"pair:" + login + "|" + address.String(): 5,
		"address:" + address.String():            20,
		"login:" + login:                         50, // выше остальных, чтобы чужие попытки не мешали войти владельцу
	}
}

// attempt помнит, что начатая попытка входа изменила в счётчиках.
type attempt struct {
	store   *Store
	blocked map[string]time.Time
}

// attempt считает попытку неудачной ещё до проверки: иначе много одновременных запросов проскочили бы мимо паузы.
// После верного ответа вызывающий отменяет её через success.
func (s *Store) attempt(ctx context.Context, login string, address netip.Addr) (*attempt, error) {
	out := &attempt{s, map[string]time.Time{}}
	limits := failureKeys(login, address)
	err := s.tx(ctx, func(tx pgx.Tx) error {
		for _, key := range slices.Sorted(maps.Keys(limits)) { // всегда в одном порядке, чтобы запросы не ждали друг друга по кругу
			// После limit ошибок пауза: минута, две, четыре, дальше по 15. Счётчик забывается через час.
			var until time.Time
			err := tx.QueryRow(ctx, `INSERT INTO login_failures AS f (key, count, blocked_until) VALUES ($1, 1, now())
				ON CONFLICT (key) DO UPDATE SET
					count = CASE WHEN f.updated_at < clock_timestamp() - interval '1 hour' THEN 1 ELSE f.count + 1 END,
					updated_at = clock_timestamp(),
					blocked_until = CASE WHEN f.updated_at >= clock_timestamp() - interval '1 hour' AND f.count + 1 >= $2
						THEN clock_timestamp() + least(interval '15 minutes', interval '1 minute' * power(2, least(f.count + 1 - $2, 10)))
						ELSE clock_timestamp() END
				WHERE f.blocked_until <= clock_timestamp()
				RETURNING blocked_until`, key, limits[key]).Scan(&until)
			if errors.Is(err, pgx.ErrNoRows) {
				return UserError("too_many_attempts")
			}
			if err != nil {
				return err
			}
			out.blocked[key] = until
		}
		return nil
	})
	return out, err
}

// success отменяет попытку. Паузу, которую тем временем вызвала другая попытка, не трогает.
func (a *attempt) success(ctx context.Context) error {
	return a.store.tx(ctx, func(tx pgx.Tx) error {
		for _, key := range slices.Sorted(maps.Keys(a.blocked)) {
			if _, err := tx.Exec(ctx, `UPDATE login_failures SET count = greatest(count - 1, 0),
				blocked_until = CASE WHEN blocked_until = $2 THEN now() ELSE blocked_until END WHERE key = $1`, key, a.blocked[key]); err != nil {
				return err
			}
		}
		return nil
	})
}

// Session описывает вошедшего администратора.
type Session struct {
	ID       int64
	Admin    Admin
	Verified bool
}

// Login проверяет пароль и начинает сессию, которой ещё нужен одноразовый код.
func (s *Store) Login(ctx context.Context, address netip.Addr, userAgent, login, password string) (token string, err error) {
	login = NormalizeLogin(login)
	if len(login) > 63 {
		login = login[:63]
	}
	login = clean(login)
	try, err := s.attempt(ctx, login, address)
	if err != nil {
		return "", err
	}
	var id int64
	var hash string
	err = s.pool.QueryRow(ctx, "SELECT id, password_hash FROM admins WHERE login = $1 AND enabled", login).Scan(&id, &hash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if !auth.CheckPassword(hash, password) {
		if id == 0 {
			login = "?" // в поле логина по ошибке могли набрать пароль
		}
		if err := s.tx(ctx, func(tx pgx.Tx) error {
			return s.audit(ctx, tx, Actor{ID: id, Login: login, Address: address}, "login.failed", "", "password")
		}); err != nil {
			return "", err
		}
		return "", UserError("bad_login")
	}
	if err := try.success(ctx); err != nil {
		return "", err
	}
	return s.newSession(ctx, s.pool, id, address, userAgent, false)
}

func (s *Store) newSession(ctx context.Context, db execer, admin int64, address netip.Addr, userAgent string, verified bool) (string, error) {
	// Заодно убираем то, что уже не действует.
	for _, q := range []string{
		"DELETE FROM admin_sessions WHERE created_at < now() - interval '1 day'",
		"DELETE FROM login_failures WHERE updated_at < now() - interval '1 day'",
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			return "", err
		}
	}
	token := rand.Text() + rand.Text()
	_, err := db.Exec(ctx, "INSERT INTO admin_sessions (token_hash, admin_id, verified, address, user_agent) VALUES ($1, $2, $3, $4, $5)",
		tokenHash(token), admin, verified, address, clean(userAgent))
	return token, err
}

// Session находит действующую сессию. touch продлевает её: фоновые обновления страницы продлевать не должны.
func (s *Store) Session(ctx context.Context, token string, touch bool) (*Session, error) {
	out := &Session{}
	var lastSeen time.Time
	err := s.pool.QueryRow(ctx, `SELECT s.id, s.verified, s.last_seen_at, `+adminColumns+`
		FROM admin_sessions s JOIN admins a ON a.id = s.admin_id
		WHERE s.token_hash = $1 AND a.enabled
			AND s.created_at > now() - CASE WHEN s.verified THEN $2::interval ELSE $3::interval END
			AND s.last_seen_at > now() - $4::interval`,
		tokenHash(token), sessionLifetime, pendingLifetime, sessionIdle).
		Scan(append([]any{&out.ID, &out.Verified, &lastSeen}, out.Admin.fields()...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if touch && time.Since(lastSeen) > time.Minute {
		_, err = s.pool.Exec(ctx, "UPDATE admin_sessions SET last_seen_at = now() WHERE id = $1", out.ID)
	}
	return out, err
}

// PendingTOTP возвращает секрет, который администратор подключает, и создаёт его при первом обращении.
func (s *Store) PendingTOTP(ctx context.Context, session int64) ([]byte, error) {
	var sealed []byte
	err := s.pool.QueryRow(ctx, `UPDATE admin_sessions SET pending_totp_enc = coalesce(pending_totp_enc, $2) WHERE id = $1 RETURNING pending_totp_enc`,
		session, s.box.Seal("totp", auth.NewTOTPSecret())).Scan(&sealed)
	if err != nil {
		return nil, err
	}
	return s.box.Open("totp", sealed)
}

// Verify принимает одноразовый или резервный код и меняет сессию на полноценную.
// Если код подключается впервые, возвращает ещё и резервные коды.
func (s *Store) Verify(ctx context.Context, ses *Session, address netip.Addr, userAgent, code string) (token string, recovery []string, err error) {
	actor := Actor{ID: ses.Admin.ID, Login: ses.Admin.Login, Address: address}
	try, err := s.attempt(ctx, actor.Login, address)
	if err != nil {
		return "", nil, err
	}
	failed := false
	err = s.tx(ctx, func(tx pgx.Tx) error {
		// Блокировка строки не даёт двум запросам использовать один код.
		var sealed []byte
		var lastStep int64
		if err := tx.QueryRow(ctx, "SELECT totp_enc, totp_last_step FROM admins WHERE id = $1 FOR UPDATE", actor.ID).Scan(&sealed, &lastStep); err != nil {
			return err
		}
		enrolling := sealed == nil
		if enrolling {
			lastStep = 0
			if err := tx.QueryRow(ctx, "SELECT pending_totp_enc FROM admin_sessions WHERE id = $1", ses.ID).Scan(&sealed); err != nil {
				return err
			}
			if sealed == nil {
				failed = true
				return nil
			}
		}
		secret, err := s.box.Open("totp", sealed)
		if err != nil {
			return err
		}
		method := "totp"
		if step, ok := auth.CheckTOTP(secret, code, time.Now(), lastStep); ok {
			if _, err := tx.Exec(ctx, "UPDATE admins SET totp_enc = $2, totp_last_step = $3 WHERE id = $1", actor.ID, sealed, step); err != nil {
				return err
			}
		} else {
			method = "recovery code"
			tag, err := tx.Exec(ctx, "DELETE FROM recovery_codes WHERE admin_id = $1 AND code_hash = $2",
				actor.ID, tokenHash(auth.NormalizeRecoveryCode(code)))
			if err != nil {
				return err
			}
			if enrolling || tag.RowsAffected() == 0 {
				failed = true
				return errRollback
			}
		}
		if enrolling {
			method = "totp enrolled"
			if recovery, err = s.replaceRecoveryCodes(ctx, tx, actor.ID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions WHERE id = $1", ses.ID); err != nil {
			return err
		}
		for key := range failureKeys(actor.Login, address) {
			if strings.HasPrefix(key, "address:") {
				continue // иначе один верный вход сбрасывал бы счётчик перебора чужих логинов
			}
			if _, err := tx.Exec(ctx, "DELETE FROM login_failures WHERE key = $1", key); err != nil {
				return err
			}
		}
		if token, err = s.newSession(ctx, tx, actor.ID, address, userAgent, true); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "login", "", method)
	})
	if err != nil && !errors.Is(err, errRollback) {
		return "", nil, err
	}
	if failed {
		if err := s.tx(ctx, func(tx pgx.Tx) error { return s.audit(ctx, tx, actor, "login.failed", "", "code") }); err != nil {
			return "", nil, err
		}
		return "", nil, UserError("bad_code")
	}
	return token, recovery, try.success(ctx)
}

var errRollback = errors.New("rollback")

func (s *Store) replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, admin int64) ([]string, error) {
	if _, err := tx.Exec(ctx, "DELETE FROM recovery_codes WHERE admin_id = $1", admin); err != nil {
		return nil, err
	}
	codes := auth.NewRecoveryCodes()
	for _, c := range codes {
		if _, err := tx.Exec(ctx, "INSERT INTO recovery_codes VALUES ($1, $2)", admin, tokenHash(auth.NormalizeRecoveryCode(c))); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func (s *Store) Logout(ctx context.Context, session int64) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM admin_sessions WHERE id = $1", session)
	return err
}

// ---------- Свой профиль ----------

type SessionInfo struct {
	ID        int64
	Address   netip.Addr
	UserAgent string
	CreatedAt time.Time
	LastSeen  time.Time
}

func (s *Store) Sessions(ctx context.Context, admin int64) ([]SessionInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, address, user_agent, created_at, last_seen_at FROM admin_sessions
		WHERE admin_id = $1 AND verified AND created_at > now() - $2::interval AND last_seen_at > now() - $3::interval
		ORDER BY last_seen_at DESC`, admin, sessionLifetime, sessionIdle)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SessionInfo])
}

// EndOtherSessions завершает все сессии администратора, кроме текущей.
func (s *Store) EndOtherSessions(ctx context.Context, a Actor, current int64) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions WHERE admin_id = $1 AND id <> $2", a.ID, current); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "profile.end_sessions", a.Login, "")
	})
}

func (s *Store) SetLanguage(ctx context.Context, admin int64, lang string) error {
	_, err := s.pool.Exec(ctx, "UPDATE admins SET language = $2 WHERE id = $1", admin, lang)
	return err
}

func (s *Store) checkOwnPassword(ctx context.Context, a Actor, password string) error {
	try, err := s.attempt(ctx, a.Login, a.Address)
	if err != nil {
		return err
	}
	var hash string
	if err := s.pool.QueryRow(ctx, "SELECT password_hash FROM admins WHERE id = $1", a.ID).Scan(&hash); err != nil {
		return err
	}
	if !auth.CheckPassword(hash, password) {
		return UserError("current_password")
	}
	return try.success(ctx)
}

// ChangePassword меняет свой пароль и завершает остальные сессии.
func (s *Store) ChangePassword(ctx context.Context, a Actor, session int64, current, next string) error {
	if err := s.checkOwnPassword(ctx, a, current); err != nil {
		return err
	}
	if !auth.PasswordOK(next) {
		return UserError("password_length")
	}
	if next == current {
		return UserError("password_same")
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE admins SET password_hash = $2, must_change_password = false WHERE id = $1", a.ID, auth.HashPassword(next)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions WHERE admin_id = $1 AND id <> $2", a.ID, session); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "profile.password", a.Login, "")
	})
}

func (s *Store) NewRecoveryCodes(ctx context.Context, a Actor, password string) (codes []string, err error) {
	if err := s.checkOwnPassword(ctx, a, password); err != nil {
		return nil, err
	}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if codes, err = s.replaceRecoveryCodes(ctx, tx, a.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "profile.recovery_codes", a.Login, "")
	})
	return codes, err
}

// ---------- Управление администраторами ----------

func (s *Store) Admins(ctx context.Context) ([]Admin, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+adminColumns+" FROM admins a ORDER BY a.login")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (a Admin, err error) { return a, row.Scan(a.fields()...) })
}

// CreateAdmin возвращает временный пароль. Его нужно сменить при первом входе.
func (s *Store) CreateAdmin(ctx context.Context, a Actor, login string, role Role) (string, error) {
	login, password := NormalizeLogin(login), rand.Text()
	if err := checkCredentials(login, password); err != nil {
		return "", err
	}
	return password, s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO admins (login, password_hash, must_change_password, role) VALUES ($1, $2, true, $3)",
			login, auth.HashPassword(password), role); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "admin.create", login, string(role))
	})
}

// UpdateAdmin меняет роль и включает или отключает администратора. Его сессии завершаются.
func (s *Store) UpdateAdmin(ctx context.Context, a Actor, id int64, role Role, enabled bool) error {
	if a.ID == id {
		return UserError("self")
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		login, err := s.lockAdmin(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE admins SET role = $2, enabled = $3 WHERE id = $1", id, role, enabled); err != nil {
			return err
		}
		if err := s.keepOwner(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admin_sessions WHERE admin_id = $1", id); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "admin.update", login, fmt.Sprintf("role=%s enabled=%t", role, enabled))
	})
}

func (s *Store) DeleteAdmin(ctx context.Context, a Actor, id int64) error {
	if a.ID == id {
		return UserError("self")
	}
	return s.tx(ctx, func(tx pgx.Tx) error {
		login, err := s.lockAdmin(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM admins WHERE id = $1", id); err != nil {
			return err
		}
		if err := s.keepOwner(ctx, tx); err != nil {
			return err
		}
		return s.audit(ctx, tx, a, "admin.delete", login, "")
	})
}

// ResetAdmin выдаёт временный пароль и отвязывает одноразовые коды, если администратор потерял доступ.
// Команда на сервере ещё и включает отключённого: она нужна, когда войти не может никто.
func (s *Store) ResetAdmin(ctx context.Context, a Actor, id int64) (password string, err error) {
	if a.ID == id {
		return "", UserError("self")
	}
	password = rand.Text()
	return password, s.tx(ctx, func(tx pgx.Tx) error {
		login, err := s.lockAdmin(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE admins SET password_hash = $2, must_change_password = true, totp_enc = NULL, totp_last_step = 0,
			enabled = enabled OR $3 WHERE id = $1`, id, auth.HashPassword(password), a == CLI); err != nil {
			return err
		}
		for _, table := range []string{"admin_sessions", "recovery_codes"} {
			if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE admin_id = $1", id); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, a, "admin.reset", login, "")
	})
}

func (s *Store) AdminID(ctx context.Context, login string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, "SELECT id FROM admins WHERE login = $1", NormalizeLogin(login)).Scan(&id)
	return id, notFound(err)
}

// lockAdmin блокирует всю таблицу: иначе два владельца могли бы одновременно отключить друг друга.
func (s *Store) lockAdmin(ctx context.Context, tx pgx.Tx, id int64) (login string, err error) {
	if _, err := tx.Exec(ctx, "LOCK TABLE admins IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return "", err
	}
	err = tx.QueryRow(ctx, "SELECT login FROM admins WHERE id = $1", id).Scan(&login)
	return login, notFound(err)
}

func (s *Store) keepOwner(ctx context.Context, tx pgx.Tx) error {
	var ok bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM admins WHERE role = 'owner' AND enabled)").Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return UserError("last_owner")
	}
	return nil
}
