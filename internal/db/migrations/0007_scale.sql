-- Быстрая работа панели на больших парках и долгой истории.

-- Устройство и VLAN сеанса раньше каждый раз искали в истории входов.
ALTER TABLE sessions
    ADD COLUMN device_id bigint REFERENCES devices (id) ON DELETE SET NULL,
    ADD COLUMN vlan_id   integer;
UPDATE sessions x SET device_id = e.device_id, vlan_id = e.vlan_id
FROM sessions s CROSS JOIN LATERAL (
    SELECT device_id, vlan_id FROM auth_events
    WHERE mac = s.mac AND switch_address = s.switch_address AND accepted AND at <= coalesce(s.ended_at, now())
    ORDER BY at DESC LIMIT 1) e
WHERE x.id = s.id;
CREATE INDEX sessions_device ON sessions (device_id, id);

-- Последние входы устройства без сортировки всей его истории.
CREATE INDEX auth_events_device_id ON auth_events (device_id, id);
DROP INDEX auth_events_device;

-- Счётчики обзора читаются из одного индекса, без таблицы.
CREATE INDEX auth_events_result ON auth_events (at) INCLUDE (accepted, observed);
DROP INDEX auth_events_at;

-- Поиск по части имени или MAC-адреса.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX auth_events_identity ON auth_events USING gin (identity gin_trgm_ops);
CREATE INDEX auth_events_mac_part ON auth_events USING gin (replace(mac::text, ':', '') gin_trgm_ops);

-- Без статистики по новым индексам база оценивает их наугад.
ANALYZE auth_events, sessions;
