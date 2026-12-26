-- Устройства, коммутаторы и политики доступа.

CREATE TABLE vlans (
    id         integer PRIMARY KEY CHECK (id BETWEEN 1 AND 4094),
    name       text NOT NULL CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE device_groups (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (name <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE devices (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- certificate: вход по 802.1X, name совпадает с CN сертификата. mac: вход по MAC-адресу.
    auth_method text NOT NULL CHECK (auth_method IN ('certificate', 'mac')),
    name        text NOT NULL CHECK (name <> ''),
    mac         macaddr UNIQUE,
    group_id    bigint REFERENCES device_groups (id) ON DELETE RESTRICT,
    note        text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    expires_at  timestamptz, -- временный доступ, NULL: бессрочно
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (auth_method <> 'mac' OR mac IS NOT NULL),
    -- Имя попадает в CN сертификата и в имя файла.
    CHECK (auth_method <> 'certificate' OR name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
);
CREATE UNIQUE INDEX devices_certificate_name ON devices (name) WHERE auth_method = 'certificate';
CREATE INDEX devices_group ON devices (group_id);

CREATE TABLE certificates (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id  bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    serial     text NOT NULL UNIQUE CHECK (serial ~ '^[0-9a-f]+$'),
    not_before timestamptz NOT NULL,
    not_after  timestamptz NOT NULL CHECK (not_after > not_before),
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- У устройства действует не больше одного сертификата.
CREATE UNIQUE INDEX certificates_active ON certificates (device_id) WHERE revoked_at IS NULL;
CREATE INDEX certificates_device ON certificates (device_id);

CREATE TABLE switches (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (name <> ''),
    address    inet NOT NULL UNIQUE CHECK (masklen(address) = CASE family(address) WHEN 4 THEN 32 ELSE 128 END),
    secret_enc bytea NOT NULL, -- ключ RADIUS в зашифрованном виде
    -- Выключать только для прошивок, которые не шлют Message-Authenticator в MAC-запросах.
    require_message_authenticator boolean NOT NULL DEFAULT true,
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Политики проверяются по возрастанию priority, срабатывает первая подходящая.
-- NULL в условии означает «любое значение». Если не подошла ни одна, доступ запрещён.
CREATE TABLE policies (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    priority   integer NOT NULL UNIQUE CHECK (priority > 0),
    name       text NOT NULL CHECK (name <> ''),
    enabled    boolean NOT NULL DEFAULT true,
    group_id   bigint REFERENCES device_groups (id) ON DELETE RESTRICT,
    switch_id  bigint REFERENCES switches (id) ON DELETE RESTRICT,
    port       text CHECK (port <> ''),
    weekdays   smallint[] CHECK (weekdays <@ ARRAY[1, 2, 3, 4, 5, 6, 7]::smallint[] AND cardinality(weekdays) > 0), -- 1: понедельник
    time_from  time,
    time_to    time,
    action     text NOT NULL CHECK (action IN ('allow', 'deny')),
    vlan_id    integer REFERENCES vlans (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((time_from IS NULL) = (time_to IS NULL)),
    CHECK ((action = 'allow') = (vlan_id IS NOT NULL))
);

-- История входов. Имена и адреса хранятся копией, чтобы записи пережили удаление устройства.
CREATE TABLE auth_events (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    accepted       boolean NOT NULL,
    auth_method    text NOT NULL CHECK (auth_method IN ('certificate', 'mac', 'unknown')),
    identity       text NOT NULL,
    mac            macaddr,
    device_id      bigint REFERENCES devices (id) ON DELETE SET NULL,
    policy_id      bigint REFERENCES policies (id) ON DELETE SET NULL,
    switch_address inet,
    port           text NOT NULL DEFAULT '',
    vlan_id        integer,
    reason         text NOT NULL -- код причины, текст на нужном языке подставляет панель
);
CREATE INDEX auth_events_at ON auth_events (at);
CREATE INDEX auth_events_mac ON auth_events (mac, at);
CREATE INDEX auth_events_device ON auth_events (device_id);
CREATE INDEX auth_events_policy ON auth_events (policy_id);
