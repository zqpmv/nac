-- Узлы RADIUS, центр сертификации и общие настройки доступа.

CREATE TABLE authorities (
    kind        text PRIMARY KEY CHECK (kind IN ('root', 'issuing')),
    certificate bytea NOT NULL, -- DER
    key_enc     bytea NOT NULL, -- PKCS #8, зашифрован главным ключом
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE nodes (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text NOT NULL UNIQUE CHECK (name <> ''),
    token_hash   bytea NOT NULL UNIQUE,
    enabled      boolean NOT NULL DEFAULT true,
    last_seen_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Одна строка настроек.
CREATE TABLE settings (
    id                 boolean PRIMARY KEY DEFAULT true CHECK (id),
    quarantine_vlan_id integer REFERENCES vlans (id) ON DELETE RESTRICT, -- NULL: незнакомым устройствам отказ
    observe_vlan_id    integer REFERENCES vlans (id) ON DELETE RESTRICT  -- не NULL: режим наблюдения
);
INSERT INTO settings DEFAULT VALUES;

ALTER TABLE policies ADD CHECK (time_from <> time_to);

ALTER TABLE auth_events
    ADD COLUMN event_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE, -- узел может прислать событие повторно
    ADD COLUMN node_id  bigint REFERENCES nodes (id) ON DELETE SET NULL,
    ADD COLUMN observed boolean NOT NULL DEFAULT false;
CREATE INDEX auth_events_node ON auth_events (node_id);

-- Номер растёт при каждом изменении того, что получают узлы. Узлы сравнивают его раз в несколько секунд.
CREATE TABLE config_version (
    id      boolean PRIMARY KEY DEFAULT true CHECK (id),
    version bigint NOT NULL
);
INSERT INTO config_version (version) VALUES (1);

CREATE FUNCTION bump_config_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE config_version SET version = version + 1;
    RETURN NULL;
END $$;

CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON devices FOR EACH STATEMENT EXECUTE FUNCTION bump_config_version();
CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON certificates FOR EACH STATEMENT EXECUTE FUNCTION bump_config_version();
CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON switches FOR EACH STATEMENT EXECUTE FUNCTION bump_config_version();
CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON policies FOR EACH STATEMENT EXECUTE FUNCTION bump_config_version();
CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON settings FOR EACH STATEMENT EXECUTE FUNCTION bump_config_version();
