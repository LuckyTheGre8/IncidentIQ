.DEFAULT_GOAL := help

COMPOSE := docker compose
PYTHON := $(shell command -v python3 2>/dev/null || echo python)

.PHONY: help env check-env compose-config up up-redis up-observability down ps logs psql redis-cli reset verify-hygiene verify-observability verify-alerting backend-fmt backend-vet backend-test backend-test-integration backend-build backend-migrate-up backend-migrate-down backend-migrate-status demo-fmt demo-vet demo-test demo-build

help: ## Show available IncidentIQ development tasks
	@$(PYTHON) -c "import re; lines=open('Makefile', encoding='utf-8').read().splitlines(); print('IncidentIQ development tasks:\n'); [print(f'  {m.group(1):<24} {m.group(2)}') for l in lines if (m:=re.match(r'^([a-zA-Z0-9_-]+):.*## (.+)$$', l))]; print('\nWindows PowerShell alternative: ./scripts/dev.ps1 help')"

env: ## Create .env and local Alertmanager webhook token from examples if missing
	@if [ -f .env ]; then \
		echo ".env already exists; leaving unchanged."; \
	else \
		cp .env.example .env && echo "Created .env from .env.example"; \
	fi
	@mkdir -p observability/alertmanager/secrets
	@if [ ! -f observability/alertmanager/secrets/webhook-token ]; then \
		cp observability/alertmanager/webhook-token.example observability/alertmanager/secrets/webhook-token && echo "Created observability/alertmanager/secrets/webhook-token"; \
	fi

check-env: ## Verify local prerequisites and .env hygiene
	@command -v docker >/dev/null 2>&1 || { echo "ERROR: docker is not installed or not on PATH"; exit 1; }
	@$(COMPOSE) version >/dev/null 2>&1 || { echo "ERROR: docker compose plugin is not available"; exit 1; }
	@test -f .env.example || { echo "ERROR: .env.example is missing"; exit 1; }
	@echo "Prerequisites look good (docker and docker compose found)."

compose-config: check-env ## Validate docker-compose.yml configuration
	@$(COMPOSE) --profile cache --profile observability config -q
	@echo "docker-compose.yml is valid."

up: check-env env ## Start core local infrastructure (PostgreSQL)
	@$(COMPOSE) up -d --wait

up-redis: check-env env ## Start local infrastructure with optional Redis profile
	@$(COMPOSE) --profile cache up -d --wait

up-observability: check-env env ## Start PostgreSQL and observability stack (OTel Collector, Prometheus, Loki, Tempo)
	@$(COMPOSE) --profile observability up -d --wait

down: check-env ## Stop local services while preserving persistent volumes
	@$(COMPOSE) --profile cache --profile observability down

ps: check-env ## Show status of local Compose services
	@$(COMPOSE) --profile cache --profile observability ps

logs: check-env ## Tail logs from local Compose services
	@$(COMPOSE) --profile cache --profile observability logs -f --tail=100

psql: check-env ## Open psql shell in the local PostgreSQL container
	@$(COMPOSE) exec postgres sh -c 'psql -U "$$POSTGRES_USER" -d "$$POSTGRES_DB"'

redis-cli: check-env ## Open redis-cli shell in the local Redis container
	@$(COMPOSE) --profile cache exec redis redis-cli

reset: check-env ## DESTRUCTIVE: stop services and delete local database/cache volumes (requires CONFIRM_RESET=yes)
	@if [ "$(CONFIRM_RESET)" != "yes" ]; then \
		echo "REFUSING RESET: This permanently deletes local PostgreSQL and Redis volumes."; \
		echo "Re-run with: make reset CONFIRM_RESET=yes"; \
		exit 1; \
	fi
	@$(COMPOSE) --profile cache --profile observability down -v --remove-orphans
	@echo "Local containers and persistent volumes removed."

verify-hygiene: ## Run repository hygiene and markdown link checks
	@python3 scripts/verify_hygiene.py

verify-observability: ## Validate observability pipeline configs and label rules
	@python3 scripts/verify_observability.py

verify-alerting: ## Validate Prometheus alert rules, Alertmanager config, and sample payloads
	@python3 scripts/verify_alerting.py

backend-fmt: ## Format Go backend source files with gofmt
	@cd backend && gofmt -w .

backend-vet: ## Run go vet across the Go backend
	@cd backend && go vet ./...

backend-test: ## Run Go backend unit tests
	@cd backend && go test -v ./...

backend-test-integration: ## Run Go PostgreSQL integration tests (requires TEST_DATABASE_URL)
	@cd backend && go test -tags=integration -count=1 -v ./tests/integration/...

backend-build: ## Build Go backend binaries into bin/
	@mkdir -p bin
	@cd backend && go build -o ../bin/incidentiq-api ./cmd/api
	@cd backend && go build -o ../bin/incidentiq-migrate ./cmd/migrate
	@cd backend && go build -o ../bin/incidentiq-worker ./cmd/worker

backend-migrate-up: ## Apply pending PostgreSQL migrations (requires DATABASE_URL)
	@cd backend && go run ./cmd/migrate up

backend-migrate-down: ## Roll back the latest PostgreSQL migration (requires DATABASE_URL)
	@cd backend && go run ./cmd/migrate down

backend-migrate-status: ## Print PostgreSQL migration status (requires DATABASE_URL)
	@cd backend && go run ./cmd/migrate status

demo-fmt: ## Format demo service Go source files with gofmt
	@cd demo && gofmt -w .

demo-vet: ## Run go vet across the demo services module
	@cd demo && go vet ./...

demo-test: ## Run deterministic demo traffic and telemetry smoke tests
	@cd demo && go test -count=1 -v ./...

demo-build: ## Build demo service binaries into bin/
	@mkdir -p bin
	@cd demo && go build -o ../bin/demo-checkout-api ./services/checkout-api
	@cd demo && go build -o ../bin/demo-orders-service ./services/orders-service
