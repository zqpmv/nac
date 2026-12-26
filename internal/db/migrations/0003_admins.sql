-- Администраторы, их сессии и журнал действий.

CREATE TABLE admins (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login                text NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    password_hash        text NOT NULL,
    must_change_password boolean NOT NULL DEFAULT false,
    role                 text NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'auditor')),
    language             text NOT NULL DEFAULT '', -- пусто: язык браузера
    enabled              boolean NOT NULL DEFAULT true,
    totp_enc             bytea, -- NULL: код ещё не настроен
    totp_last_step       bigint NOT NULL DEFAULT 0, -- защита от повторного использования кода
    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
    admin_id  bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    PRIMARY KEY (admin_id, code_hash)
);

CREATE TABLE admin_sessions (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash       bytea NOT NULL UNIQUE,
    admin_id         bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    verified         boolean NOT NULL, -- false: пароль верный, одноразовый код ещё не введён
    pending_totp_enc bytea, -- секрет, который администратор сейчас подключает
    address          inet NOT NULL,
    user_agent       text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX admin_sessions_admin ON admin_sessions (admin_id);

CREATE TABLE login_failures (
    key           text PRIMARY KEY,
    count         integer NOT NULL,
    blocked_until timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    admin_id    bigint REFERENCES admins (id) ON DELETE SET NULL,
    admin_login text NOT NULL, -- копия: запись должна пережить удаление администратора
    address     inet,
    action      text NOT NULL,
    object      text NOT NULL DEFAULT '',
    details     text NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_admin ON audit_log (admin_id);
CREATE INDEX auth_events_reason ON auth_events (reason, at);
