#!/bin/sh
# Создаёт .env со случайным паролем базы. Существующий файл не трогает.
set -eu
cd "$(dirname "$0")/.."
[ -e .env ] && exit 0
password=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
umask 077
printf 'POSTGRES_PASSWORD=%s\nNAC_HTTP_PORT=8080\n' "$password" > .env
echo "Created .env"
