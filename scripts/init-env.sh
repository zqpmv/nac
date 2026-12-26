#!/bin/sh
# Создаёт .env со случайными секретами. В существующий файл дописывает только то, чего в нём нет.
set -eu
cd "$(dirname "$0")/.."
umask 077
touch .env
add() { grep -q "^$1=" .env || echo "$1=$2" >> .env; }
random() { od -An -v -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

add POSTGRES_PASSWORD "$(random 24)"
# Без этого ключа не прочитать ключи центра сертификации и коммутаторов. Храните копию отдельно от базы.
add NAC_MASTER_KEY "$(random 32)"
# По этому времени работают расписания в политиках, например Asia/Jerusalem.
add NAC_TIMEZONE UTC
# Имена и IP-адреса сервера через запятую: по ним открывают панель, они попадают в её сертификат.
add NAC_HOSTNAMES "localhost,$(uname -n)"
add NAC_HTTPS_PORT 443
