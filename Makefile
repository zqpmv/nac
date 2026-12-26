.PHONY: up update down logs test stand load check backup restore

TEST_DB_PORT ?= 55432

up: ## собрать и запустить стенд, дождаться готовности
	./scripts/init-env.sh
	docker compose up -d --build --wait
	@code=$$(docker compose exec -T nac nac setup-code); \
	port=$$(sed -n 's/^NAC_HTTPS_PORT=//p' .env); \
	echo "https://localhost:$$port$${code:+  setup code: $$code}"

update: backup ## обновить: копия базы, свежие базовые образы, новая версия
	docker compose build --pull --no-cache # иначе исправления Alpine взялись бы из кеша
	docker compose pull --ignore-buildable
	$(MAKE) up

down: ## остановить стенд, данные сохраняются
	docker compose down

logs:
	docker compose logs -f

backup: ## создать резервную копию сейчас
	docker compose run --rm -T --no-deps backup once

restore: ## вернуть базу из копии: make restore FILE=backups/nac-....dump
	./scripts/restore.sh "$(FILE)"

check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...

test: check ## все тесты на временной базе в Docker
	@docker run -d --rm --name nac-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:$(TEST_DB_PORT):5432 postgres:18-alpine >/dev/null
	@trap 'docker stop nac-test-db >/dev/null' EXIT; \
	until docker exec nac-test-db pg_isready -q -h 127.0.0.1; do sleep 0.5; done; \
	NAC_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:$(TEST_DB_PORT)/postgres go test -race -count=1 ./...

stand: ## сквозная проверка с настоящим FreeRADIUS и клиентом 802.1X, коммутатор не нужен
	./test/stand.sh

load: ## нагрузочная проверка на 50 000 устройств, занимает несколько минут
	./test/load.sh
