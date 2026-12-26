#!/bin/sh
# Копирует базу раз в сутки. Работает внутри контейнера backup.
# backup.sh once создаёт одну копию сейчас.
set -u
umask 077
dir=/backups
keep=${NAC_BACKUP_KEEP_DAYS:-14}

record() { # файл, размер, ошибка
  psql -qAt -v ON_ERROR_STOP=1 -v file="$1" -v size="$2" -v err="$3" >/dev/null <<'SQL'
INSERT INTO backups (file, size, error) VALUES (:'file', :'size'::bigint, :'err');
SQL
}

backup() {
  name="nac-$(date -u +%Y%m%d-%H%M%S).dump"
  # Сессии администраторов в копию не попадают: после восстановления нужно войти заново.
  if ! err=$( { pg_dump -Fc --exclude-table-data=admin_sessions -f "$dir/.partial" &&
    pg_restore --list "$dir/.partial" >/dev/null && sync && mv "$dir/.partial" "$dir/$name"; } 2>&1); then
    rm -f "$dir/.partial"
    err=$(printf '%s' "${err:-unknown error}" | head -n 1 | cut -c 1-200)
    echo "backup failed: $err" >&2
    record "" 0 "$err"
    return 1
  fi
  echo "backup created: $name"
  record "$name" "$(stat -c %s "$dir/$name")" ""
  # Старые копии удаляются только после удачной новой.
  find "$dir" -maxdepth 1 -name 'nac-*.dump' -mtime +"$keep" -delete
}

if [ "${1:-}" = once ]; then backup; exit; fi
while :; do
  if [ -z "$(find "$dir" -maxdepth 1 -name 'nac-*.dump' -mmin -1435)" ]; then
    backup || sleep 3300
  fi
  sleep 300
done
