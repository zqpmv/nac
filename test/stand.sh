#!/bin/bash
# Сквозная проверка без коммутатора: настоящий FreeRADIUS, сервер, база и клиент 802.1X.
# Работает в отдельном проекте Docker и не трогает основной стенд.
set -euo pipefail
cd "$(dirname "$0")/.."
export STAND_DIR=$(mktemp -d) COMPOSE_PROJECT_NAME=nac-stand
export COMPOSE_FILE="compose.yml:test/compose.yml${STAND_COMPOSE_EXTRA:+:$STAND_COMPOSE_EXTRA}"
export POSTGRES_PASSWORD=stand NAC_MASTER_KEY=$(printf 'ab%.0s' $(seq 32)) NAC_TIMEZONE=UTC
chmod 755 "$STAND_DIR"
pass=0 fail=0

cleanup() {
  [ "$fail" = 0 ] && [ "${finished:-}" ] || docker compose logs --tail 60 nac radius || true
  node2 down -v --timeout 3 >/dev/null 2>&1 || true
  docker compose down -v --timeout 3 >/dev/null 2>&1 || true
  rm -rf "$STAND_DIR"
}
# Второй узел ставится так же, как на отдельный компьютер.
node2() {
  COMPOSE_PROJECT_NAME=nac-stand-node COMPOSE_FILE="compose.node.yml:test/compose.node.yml${STAND_NODE_EXTRA:+:$STAND_NODE_EXTRA}" \
    NAC_SERVER_URL=https://nac:8443 NAC_NODE_TOKEN="${node_token:-none}" docker compose "$@"
}
trap cleanup EXIT

RADIUS=172.31.250.10
sql() { docker compose exec -T postgres psql -qAt -U nac -v ON_ERROR_STOP=1 -c "$1"; }
nac() { docker compose exec -T nac nac "$@"; }
tls() { docker compose exec -T strict client tls $RADIUS "$strict_secret" "/work/$1" "$2"; }
mab() { docker compose exec -T strict client mab $RADIUS "$strict_secret" "$1" "$2"; }
raw() { docker compose exec -T "$1" client raw $RADIUS "$2" "$3"; }
acct() { docker compose exec -T strict client acct $RADIUS "$strict_secret" "$@"; }
requests() { # сколько запросов на отключение получил коммутатор
  docker compose exec -T strict sh -c "grep -ci '$1' /tmp/requests || true"
}
cert() { # выпустить сертификат в каталог
  mkdir -p "$STAND_DIR/$2"
  nac device-cert "$1" > "$STAND_DIR/$2/$1.p12" 2> "$STAND_DIR/$2/$1.pass"
  nac ca-cert > "$STAND_DIR/$2/ca.crt"
}
check() { # название, получено, ожидалось
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok    $1"
  else fail=$((fail + 1)); echo "FAIL  $1: got '$2', want '$3'"; fi
}
# Ждёт, пока узел получит текущую версию настроек.
synced() {
  local want; want="$(sql 'SELECT version FROM config_version')-UTC"
  for _ in $(seq 60); do
    docker compose logs --no-log-prefix radius 2>/dev/null | grep '"settings updated"' | tail -1 | grep -q "\"version\":\"$want\"" && { sleep 1; return; }
    sleep 0.5
  done
  echo "node did not receive version $want"; exit 1
}
# Ждёт, пока запрос к базе вернёт t.
eventually() {
  for _ in $(seq 40); do [ "$(sql "$1")" = t ] && { echo yes; return; }; sleep 0.5; done
  echo no
}

docker compose up -d --build --wait --quiet-pull 2>&1 | tail -5

sql "INSERT INTO vlans VALUES (10,'office'),(20,'printers'),(30,'lab'),(77,'observe'),(99,'quarantine');
     INSERT INTO device_groups (name) VALUES ('staff'),('printers'),('lab');
     INSERT INTO devices (auth_method,name,group_id) VALUES ('certificate','pc-01',1);
     INSERT INTO devices (auth_method,name,mac,group_id) VALUES ('mac','printer','00:e0:fc:12:34:56',2);
     INSERT INTO policies (priority,name,group_id,action,vlan_id) VALUES (10,'staff',1,'allow',10),(20,'printers',2,'allow',20),(30,'lab',3,'allow',30);"
strict_secret=$(nac switch-add strict 172.31.250.11)
legacy_secret=$(nac switch-add legacy 172.31.250.12 no-message-authenticator)
docker compose exec -d strict switch.py "$strict_secret"
cert pc-01 a
synced

check "computer with a certificate" "$(tls a pc-01)" 10
check "printer by MAC" "$(mab 00e0fc123456 00-E0-FC-12-34-56)" 20
check "MAC differs from the address" "$(mab 00e0fc123456 02-00-00-00-00-09)" reject
check "unknown MAC" "$(mab aabbccddeeff aa-bb-cc-dd-ee-ff)" reject
check "password instead of a certificate" "$(mab ivan 02-00-00-00-00-09)" reject
check "no Message-Authenticator, strict switch" "$(raw strict "$strict_secret" 00e0fc123456)" timeout
check "no Message-Authenticator, legacy switch" "$(raw legacy "$legacy_secret" 00e0fc123456)" accept
check "switch probes the server" "$(mab nac-probe 02-00-00-00-00-09)" reject
check "the probe is not in the history" "$(eventually "SELECT count(*) = 0 FROM auth_events WHERE identity = 'nac-probe'")" yes
check "wrong RADIUS secret" "$(docker compose exec -T strict client mab $RADIUS "$legacy_secret" 00e0fc123456 00-e0-fc-12-34-56)" timeout
check "unregistered switch" "$(raw stranger "$strict_secret" 00e0fc123456)" timeout

check "accounting start" "$(acct Start s1 00-E0-FC-12-34-56)" ok
check "accounting update" "$(acct Interim-Update s1 00-E0-FC-12-34-56)" ok
check "session is online with traffic over 4 GB" "$(eventually "SELECT count(*) = 1 FROM sessions WHERE ended_at IS NULL AND ip = '10.0.0.7' AND port = 'port-1' AND bytes_in = 1000 AND bytes_out = 4294967301")" yes
sql "INSERT INTO disconnects (switch_address, mac, kind, admin_login) VALUES ('172.31.250.11', '00e0fc123456', 'bounce', 'stand')"
check "port restart from the panel" "$(eventually "SELECT count(*) = 1 FROM disconnects WHERE kind = 'bounce' AND result = 'ok'")" yes
check "the switch received it" "$(requests 'bounce 00-E0-FC-12-34-56')" 1
check "accounting stop" "$(acct Stop s1 00-E0-FC-12-34-56)" ok
check "session has ended" "$(eventually "SELECT count(*) = 1 FROM sessions WHERE ended_at IS NOT NULL")" yes

mkdir -p "$STAND_DIR/evil"
docker compose exec -T strict bash -c 'cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=pc-01 -keyout k -out c -days 2 2>/dev/null && openssl pkcs12 -export -in c -inkey k -passout pass:evil' > "$STAND_DIR/evil/pc-01.p12"
echo evil > "$STAND_DIR/evil/pc-01.pass"; cp "$STAND_DIR/a/ca.crt" "$STAND_DIR/evil/"
check "certificate of a foreign authority" "$(tls evil pc-01)" reject
check "its rejection is in the history" "$(eventually "SELECT count(*) > 0 FROM auth_events WHERE reason = 'certificate_failed' AND NOT accepted")" yes

cert pc-01 b
sql "UPDATE devices SET group_id = 3 WHERE name = 'pc-01'; UPDATE settings SET quarantine_vlan_id = 99;"
synced
check "changed group disconnects the computer" "$(eventually "SELECT count(*) = 1 FROM disconnects WHERE admin_login = '' AND mac = '020000000001' AND result = 'ok'")" yes
check "the switch received it once" "$(requests 'disconnect 02-00-00-00-00-01')" 1
check "the printer stays online" "$(requests 'disconnect 00-E0-FC-12-34-56')" 0
check "replaced certificate" "$(tls a pc-01)" reject
check "new certificate and group" "$(tls b pc-01)" 30
check "unknown MAC goes to quarantine" "$(mab aabbccddeeff aa-bb-cc-dd-ee-ff)" 99

sql "UPDATE devices SET enabled = false WHERE name = 'pc-01'; UPDATE devices SET expires_at = now() - interval '1 minute' WHERE name = 'printer';"
synced
check "disabled computer" "$(tls b pc-01)" reject
check "expired access" "$(mab 00e0fc123456 00-e0-fc-12-34-56)" reject
sql "UPDATE settings SET observe_vlan_id = 77;"
synced
check "observe mode lets a disabled computer in" "$(tls b pc-01)" 77
check "and records the real reason" "$(eventually "SELECT count(*) > 0 FROM auth_events WHERE observed AND reason = 'device_disabled'")" yes

sql "UPDATE settings SET observe_vlan_id = NULL; UPDATE devices SET enabled = true, expires_at = NULL;"
synced
docker compose stop --timeout 3 nac postgres 2>/dev/null
check "server is down: computer" "$(tls b pc-01)" 30
check "server is down: printer" "$(mab 00e0fc123456 00-e0-fc-12-34-56)" 20
docker compose restart --timeout 5 --no-deps radius 2>/dev/null
for _ in $(seq 40); do docker compose exec -T radius nac node-healthcheck 2>/dev/null && break; sleep 0.5; done
check "node restarted without the server" "$(tls b pc-01)" 30
docker compose start --wait postgres nac 2>/dev/null || docker compose up -d --wait --no-build postgres nac 2>/dev/null
check "events from that time are delivered" "$(eventually "SELECT count(*) >= 3 FROM auth_events WHERE accepted AND node_id = 1 AND at > (SELECT max(at) FROM auth_events WHERE observed)")" yes
docker compose stop --timeout 3 radius 2>/dev/null
check "node is stopped: no answer" "$(mab 00e0fc123456 00-e0-fc-12-34-56)" timeout

node_token=$(nac node-add second)
node2 up -d --build --wait --quiet-pull 2>&1 | tail -2
check "second node answers instead" "$(docker compose exec -T strict client mab 172.31.250.20 "$strict_secret" 00e0fc123456 00-e0-fc-12-34-56)" 20
docker compose start --wait radius 2>/dev/null || docker compose up -d --wait --no-build radius 2>/dev/null

# Копия, потеря данных, восстановление.
docker compose stop --timeout 3 backup 2>/dev/null
docker compose run --rm -T --no-deps backup once
file=$(sql "SELECT file FROM backups WHERE error = '' ORDER BY id DESC LIMIT 1")
docker compose run --rm -T --no-deps --entrypoint cat backup "/backups/$file" > "$STAND_DIR/copy.dump"
sql "DELETE FROM certificates; DELETE FROM devices"
synced
check "devices are lost" "$(mab 00e0fc123456 00-e0-fc-12-34-56)" 99
# Так выглядит перенос на новый компьютер: у соседнего узла токен, которого нет в копии.
sql "UPDATE nodes SET token_hash = 'x' WHERE name = 'local'"
docker compose run --rm -T --no-deps --entrypoint sh nac -c 'echo stale > /run/nac-token/token'
echo broken > "$STAND_DIR/broken.dump"
check "a damaged copy is refused" "$(YES=1 ./scripts/restore.sh "$STAND_DIR/broken.dump" >/dev/null 2>&1 && echo restored || echo refused)" refused
for round in 1 2; do
  YES=1 ./scripts/restore.sh "$STAND_DIR/copy.dump" > "$STAND_DIR/restore.log" 2>&1 || { cat "$STAND_DIR/restore.log"; exit 1; }
  synced
  check "restore $round: printer" "$(mab 00e0fc123456 00-e0-fc-12-34-56)" 20
  check "restore $round: computer" "$(tls b pc-01)" 30
done
check "nodes are connected after the restore" "$(eventually "SELECT count(*) = 2 FROM nodes WHERE last_seen_at > now() - interval '5 seconds'")" yes

finished=1
echo "Passed $pass, failed $fail"
[ "$fail" = 0 ]
