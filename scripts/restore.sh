#!/bin/sh
# Возвращает базу из резервной копии: scripts/restore.sh backups/nac-20260101-000000.dump
set -eu
[ -f "${1:-}" ] || { echo "usage: $0 <backup file>" >&2; exit 2; }
file=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")/.."

if [ "${YES:-}" != 1 ]; then
  printf 'Replace the current database with %s? Type yes: ' "$file"
  read -r answer
  [ "$answer" = yes ] || exit 1
fi

docker compose up -d --wait postgres
echo "Checking the file"
docker compose exec -T postgres sh -c 'umask 077; cat > /tmp/restore.dump && pg_restore --no-owner -f /tmp/restore.sql /tmp/restore.dump' < "$file"
if docker compose exec -T postgres psql -qAt -U nac -c "SELECT 1 FROM config_version" >/dev/null 2>&1; then
  echo "Saving the current database first"
  docker compose run --rm -T --no-deps backup once
fi

docker compose stop nac backup
echo "Restoring"
# Одна транзакция: при любой ошибке остаётся прежняя база.
docker compose exec -T postgres sh -c '{
  echo "BEGIN; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION pg_database_owner; GRANT USAGE ON SCHEMA public TO PUBLIC;"
  cat /tmp/restore.sql
  # Узлы могли уже видеть более новую версию настроек. Новый номер заставит их забрать восстановленные.
  echo "UPDATE public.config_version SET version = greatest(version + 1, extract(epoch FROM now())::bigint); COMMIT;"
} | psql -q -U nac -d nac -v ON_ERROR_STOP=1 >/dev/null; code=$?; rm -f /tmp/restore.dump /tmp/restore.sql; exit $code' || {
  echo "Restore failed, the previous database is unchanged" >&2
  docker compose start nac backup
  exit 1
}
docker compose up -d --no-build --wait nac
# Сервер мог выдать соседнему узлу новый токен.
docker compose restart radius
docker compose up -d --no-build --wait
echo "Restored. Sign in to the panel again."
