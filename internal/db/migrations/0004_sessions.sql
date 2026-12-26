-- Сеансы устройств по данным учёта RADIUS и запросы на отключение.

ALTER TABLE switches
    -- От прошивки зависят команды настройки и возможность перезапустить порт.
    ADD COLUMN platform text NOT NULL DEFAULT 'other' CHECK (platform IN ('huawei-v200', 'huawei-v600', 'other'));

ALTER TABLE settings
    -- Когда меняются устройства и политики, сразу отключать тех, для кого изменилось решение.
    ADD COLUMN auto_disconnect boolean NOT NULL DEFAULT true;

CREATE TABLE sessions (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    switch_address  inet NOT NULL,
    acct_session_id text NOT NULL,
    node_id         bigint REFERENCES nodes (id) ON DELETE SET NULL,
    mac             macaddr,
    identity        text NOT NULL,
    port            text NOT NULL,
    ip              inet,
    bytes_in        bigint NOT NULL, -- от устройства
    bytes_out       bigint NOT NULL, -- к устройству
    started_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    ended_at        timestamptz,
    end_cause       text NOT NULL DEFAULT '',
    UNIQUE (switch_address, acct_session_id)
);
CREATE INDEX sessions_open ON sessions (switch_address, mac) WHERE ended_at IS NULL;
CREATE INDEX sessions_node ON sessions (node_id);

CREATE TABLE disconnects (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    created_at     timestamptz NOT NULL DEFAULT now(),
    switch_address inet NOT NULL,
    mac            macaddr NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('disconnect', 'bounce')),
    admin_login    text NOT NULL DEFAULT '', -- пусто: узел отключил сам после изменения настроек
    node_id        bigint REFERENCES nodes (id) ON DELETE SET NULL,
    claimed_at     timestamptz,
    result         text NOT NULL DEFAULT '' -- пусто: ответа ещё нет
);
CREATE INDEX disconnects_waiting ON disconnects (created_at) WHERE claimed_at IS NULL;
CREATE INDEX disconnects_switch ON disconnects (switch_address, created_at);
CREATE INDEX disconnects_node ON disconnects (node_id);
