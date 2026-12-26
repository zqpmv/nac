#!/bin/bash
# Нагрузочная проверка на этом компьютере: большой парк, долгая история, настоящий FreeRADIUS.
# Работает в отдельном проекте Docker и не трогает основной стенд. Нужны Docker на Linux и Go.
set -euo pipefail
cd "$(dirname "$0")/.."
devices=${LOAD_DEVICES:-50000} switches=${LOAD_SWITCHES:-200} events=${LOAD_EVENTS:-3000000} sessions=${LOAD_SESSIONS:-300000}
logins=$((devices / 3 < 15000 ? devices / 3 : 15000))
export STAND_DIR=$(mktemp -d) COMPOSE_PROJECT_NAME=nac-load
export COMPOSE_FILE="compose.yml:test/compose.yml${STAND_COMPOSE_EXTRA:+:$STAND_COMPOSE_EXTRA}"
export POSTGRES_PASSWORD=stand NAC_MASTER_KEY=$(printf 'ab%.0s' $(seq 32)) NAC_TIMEZONE=UTC
chmod 755 "$STAND_DIR"

cleanup() {
  if [ "${LOAD_KEEP:-}" ]; then echo "left running, remove with: docker compose -p nac-load down -v"; else
    docker compose down -v --timeout 3 >/dev/null 2>&1 || true
  fi
  rm -rf "$STAND_DIR"
}
trap cleanup EXIT

RADIUS=172.31.250.10
sql() { docker compose exec -T postgres psql -qAt -U nac -v ON_ERROR_STOP=1 -c "$1"; }
step() { echo; echo "== $1"; }
cpu() { # сколько секунд процессора потратил контейнер
  docker compose exec -T "$1" sh -c 'sed -n "s/^usage_usec //p" /sys/fs/cgroup/cpu.stat 2>/dev/null || awk "{print \$1 / 1000}" /sys/fs/cgroup/cpuacct/cpuacct.usage' |
    awk '{printf "%.3f", $1 / 1e6}'
}
# Ждёт, пока узел получит текущую версию настроек.
synced() {
  local want; want="$(sql 'SELECT version FROM config_version')-UTC"
  for _ in $(seq 600); do
    docker compose logs --no-log-prefix --tail 2000 radius 2>/dev/null | grep '"settings updated"' | tail -1 | grep -q "\"version\":\"$want\"" && return
    sleep 0.2
  done
  echo "node did not receive version $want"; exit 1
}
delivered() { # таблица, условие, сколько ждём
  local start=$SECONDS now=-1 before
  while before=$now; now=$(sql "SELECT count(*) FROM $1 WHERE $2"); [ "$now" -lt "$3" ] && { [ "$now" != "$before" ] || [ $((SECONDS - start)) -lt 5 ]; }; do sleep 1; done
  echo "$now of $3 records are in the database $((SECONDS - start)) s after the last answer"
}

go build -o "$STAND_DIR/load" ./test/load
docker compose up -d --build --wait --quiet-pull postgres nac radius strict 2>&1 | tail -3
# С этого компьютера запросы приходят с адреса шлюза сети Docker.
host=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' nac-load_default)
secret=$(docker compose exec -T nac nac switch-add load "$host")
strict_secret=$(docker compose exec -T nac nac switch-add strict 172.31.250.11)

step "filling the database: $devices devices, $switches switches, $events logins, $sessions sessions"
start=$SECONDS
sql "INSERT INTO vlans SELECT v, 'vlan-' || v FROM generate_series(10, 60) v;
     INSERT INTO device_groups (name) SELECT 'group-' || g FROM generate_series(1, 50) g;
     INSERT INTO switches (name, address, secret_enc, platform)
       SELECT 'switch-' || n, '10.200.0.0'::inet + n, (SELECT secret_enc FROM switches WHERE name = 'load'), 'huawei-v200' FROM generate_series(1, $switches) n;
     -- Каждое третье устройство входит по MAC, остальные по сертификату.
     INSERT INTO devices (auth_method, name, mac, group_id, note)
       SELECT 'mac', 'printer-' || n, ('02bb' || lpad(to_hex(n), 8, '0'))::macaddr, n % 50 + 1, 'floor ' || n % 9 FROM generate_series(1, $devices / 3) n;
     INSERT INTO devices (auth_method, name, group_id, note)
       SELECT 'certificate', 'pc-' || n, n % 50 + 1, 'room ' || n % 900 FROM generate_series(1, $devices - $devices / 3) n;
     INSERT INTO certificates (device_id, serial, not_before, not_after)
       SELECT id, md5(id::text), now() - interval '1 day', now() + (id % 700 + 1) * interval '1 day' FROM devices WHERE auth_method = 'certificate';
     INSERT INTO policies (priority, name, group_id, weekdays, time_from, time_to, action, vlan_id)
       SELECT g, 'night-' || g, g, '{6,7}', '22:00', '06:00', 'deny', NULL FROM generate_series(1, 50) g;
     INSERT INTO policies (priority, name, group_id, action, vlan_id) SELECT 100 + g, 'allow-' || g, g, 'allow', 10 + g FROM generate_series(1, 50) g;"
# Каждое устройство входит раз в час, поэтому история занимает events / devices часов.
# 95% входов разрешены, остальные от незнакомых устройств.
history() {
  sql "SET synchronous_commit = off;
       INSERT INTO auth_events (at, accepted, auth_method, identity, mac, device_id, policy_id, switch_address, port, vlan_id, reason)
       SELECT now() - interval '1 hour' * (($events - n)::float8 / $devices), n % 20 > 0, CASE WHEN n % 20 > 0 AND d % 3 > 0 THEN 'certificate' ELSE 'mac' END,
         CASE WHEN n % 20 = 0 THEN '02cc' || lpad(to_hex(d % 500), 8, '0') ELSE 'pc-' || d END, (CASE WHEN n % 20 = 0 THEN '02cc' || lpad(to_hex(d % 500), 8, '0') ELSE '02bb' || lpad(to_hex(d), 8, '0') END)::macaddr,
         CASE WHEN n % 20 > 0 THEN d END, CASE WHEN n % 20 > 0 THEN 51 + d % 50 END, '10.200.0.0'::inet + (d % $switches + 1),
         'GigabitEthernet0/0/' || d % 48 + 1, CASE WHEN n % 20 > 0 THEN 11 + d % 50 END, CASE WHEN n % 20 > 0 THEN 'allowed' ELSE 'unknown_device' END
       FROM (SELECT n, (n::bigint * 7919 % $devices + 1)::int d FROM generate_series($1::int, $2::int) n) x"
}
history 1 $((events / 2)) & first=$!
history $((events / 2 + 1)) "$events"
wait $first
sql "INSERT INTO sessions (switch_address, acct_session_id, mac, identity, port, ip, bytes_in, bytes_out, started_at, updated_at, ended_at, device_id, vlan_id)
       SELECT '10.200.0.0'::inet + (d % $switches + 1), 'old-' || n, ('02bb' || lpad(to_hex(d), 8, '0'))::macaddr, 'pc-' || d, 'GigabitEthernet0/0/' || d % 48 + 1,
         '10.0.0.0'::inet + d, n * 1000::bigint, n * 9000::bigint, now() - age - interval '8 hours', now() - age, CASE WHEN n <= $sessions - $devices * 4 / 5 THEN now() - age END, d, 11 + d % 50
       FROM (SELECT n, n % $devices + 1 d, CASE WHEN n <= $sessions - $devices * 4 / 5 THEN interval '30 days' * random() ELSE interval '0' END age FROM generate_series(1, $sessions) n) x"
sql "VACUUM ANALYZE"
echo "took $((SECONDS - start)) s, database size $(sql "SELECT pg_size_pretty(pg_database_size('nac'))"), one login takes $(sql "SELECT pg_total_relation_size('auth_events') / count(*) FROM auth_events") bytes"

step "settings reach the node"
synced
start=$(date +%s%N)
sql "UPDATE devices SET note = 'x' WHERE id = 1"; synced
echo "a change arrives in $((($(date +%s%N) - start) / 1000000)) ms, the copy takes $(docker compose exec -T radius stat -c %s /var/lib/nac-node/snapshot.json | awk '{printf "%.1f", $1 / 1e6}') MB"

step "logins by MAC, $logins devices"
for parallel in 8 64 256; do
  before=$(cpu radius); mark=$(sql "SELECT coalesce(max(id), 0) FROM auth_events")
  "$STAND_DIR/load" mab $RADIUS:1812 "$secret" "$logins" $parallel | sed "s/^/$parallel at once: /"
  echo "  $(awk -v a="$before" -v b="$(cpu radius)" -v n="$logins" 'BEGIN {printf "%.2f", (b - a) * 1000 / n}') ms of processor time each"
  delivered auth_events "id > $mark" "$logins"
done

step "accounting, $logins sessions"
"$STAND_DIR/load" acct $RADIUS:1813 "$secret" "$logins" 64
delivered sessions "acct_session_id LIKE 'load-%'" "$logins"

step "logins with a certificate"
docker compose exec -T nac nac device-cert pc-1 > "$STAND_DIR/pc-1.p12" 2> "$STAND_DIR/pc-1.pass"
docker compose exec -T nac nac ca-cert > "$STAND_DIR/ca.crt"
synced
before=$(cpu radius) start=$(date +%s%N) count=1000
docker compose exec -T strict sh -c "seq $count | xargs -P 16 -I{} client tls $RADIUS $strict_secret /work pc-1 | sort | uniq -c"
awk -v ns=$(($(date +%s%N) - start)) -v n=$count -v a="$before" -v b="$(cpu radius)" \
  'BEGIN {printf "%.0f per second together with the clients on this computer, %.1f ms of processor time each\n", n * 1e9 / ns, (b - a) * 1000 / n}'

step "panel pages"
token=$(openssl rand -hex 20)
sql "INSERT INTO admins (login, password_hash, role, language) VALUES ('load', 'x', 'owner', 'en');
     INSERT INTO admin_sessions (token_hash, admin_id, verified, address, user_agent) SELECT sha256('$token'), id, true, '127.0.0.1', '' FROM admins WHERE login = 'load'"
panel=https://$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q nac)"):8080
"$STAND_DIR/load" pages "$panel" "$token" / /devices '/devices?q=pc-1234' '/devices?page=500' "/devices/$((devices / 2))" /groups /policies /switches /switches/5 \
  /sessions '/sessions?q=pc-1234' '/sessions?q=absent-name' '/sessions?ended=1' /history '/history?q=pc-1234' '/history?q=absent-name' '/history?result=observed' /search?q=pc-1234 /search?q=absent-name /audit /devices/export

step "memory"
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $(docker compose ps -q nac radius postgres)
