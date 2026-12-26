-- Уведомления через Gotify, резервные копии и отправка журналов наружу.

CREATE TABLE gotify (
    id        boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled   boolean NOT NULL DEFAULT false,
    url       text NOT NULL DEFAULT '',
    token_enc bytea, -- токен приложения Gotify в зашифрованном виде
    language  text NOT NULL DEFAULT 'ru',
    kinds     text[] NOT NULL DEFAULT '{unknown,denied,switches,nodes,admins,backups}'
);
INSERT INTO gotify DEFAULT VALUES;

-- Очередь: уведомление ждёт здесь, пока Gotify недоступен.
CREATE TABLE notifications (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert      text NOT NULL,
    count      integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    send_after timestamptz NOT NULL,
    attempts   integer NOT NULL DEFAULT 0,
    sent_at    timestamptz,
    error      text NOT NULL DEFAULT ''
);
CREATE INDEX notifications_alert ON notifications (alert, sent_at);

-- До какой записи журнала дошёл каждый получатель.
CREATE TABLE cursors (
    name    text PRIMARY KEY,
    last_id bigint NOT NULL
);

CREATE TABLE backups (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    file     text NOT NULL DEFAULT '',
    size     bigint NOT NULL DEFAULT 0,
    error    text NOT NULL DEFAULT '', -- пусто: копия готова
    notified boolean NOT NULL DEFAULT false
);

ALTER TABLE nodes ADD COLUMN reported_down boolean NOT NULL DEFAULT false;
ALTER TABLE disconnects ADD COLUMN checked boolean NOT NULL DEFAULT false;
UPDATE disconnects SET checked = true;
CREATE INDEX disconnects_unchecked ON disconnects (created_at) WHERE NOT checked;
CREATE INDEX sessions_ended ON sessions (ended_at);
