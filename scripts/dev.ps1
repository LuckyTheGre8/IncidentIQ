[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'env', 'check-env', 'compose-config', 'up', 'up-redis', 'up-observability', 'down', 'ps', 'logs', 'psql', 'redis-cli', 'reset', 'verify-hygiene', 'verify-observability', 'verify-alerting', 'backend-fmt', 'backend-vet', 'backend-test', 'backend-test-integration', 'backend-build', 'backend-migrate-up', 'backend-migrate-down', 'backend-migrate-status', 'demo-fmt', 'demo-vet', 'demo-test', 'demo-build')]
    [string]$Task = 'help',

    [switch]$ConfirmReset
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Require-DockerCompose {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "ERROR: 'docker' is not installed or not on PATH. See docs/operations/local-development.md."
    }
    & docker compose version *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "ERROR: 'docker compose' plugin is unavailable."
    }
}

try {
    switch ($Task) {
        'help' {
            Write-Output "IncidentIQ PowerShell development tasks:"
            Write-Output ""
            Write-Output "  help            Show available development tasks"
            Write-Output "  env             Create .env from .env.example if .env does not exist"
            Write-Output "  check-env       Verify local prerequisites and .env.example"
            Write-Output "  compose-config  Validate docker-compose.yml configuration"
            Write-Output "  up                       Start core local infrastructure (PostgreSQL)"
            Write-Output "  up-redis                 Start local infrastructure with optional Redis profile"
            Write-Output "  up-observability         Start PostgreSQL and observability stack (OTel, Prom, Loki, Tempo)"
            Write-Output "  down                     Stop local services while preserving persistent volumes"
            Write-Output "  ps              Show status of local Compose services"
            Write-Output "  logs            Tail logs from local Compose services"
            Write-Output "  psql            Open psql shell in the local PostgreSQL container"
            Write-Output "  redis-cli       Open redis-cli shell in the local Redis container"
            Write-Output "  reset           DESTRUCTIVE: delete local containers and volumes (-ConfirmReset)"
            Write-Output "  verify-hygiene           Run repository hygiene and markdown link checks"
            Write-Output "  verify-observability     Validate observability pipeline configs and label rules"
            Write-Output "  verify-alerting          Validate Prometheus rules, Alertmanager config, and samples"
            Write-Output "  backend-fmt              Format Go backend source files with gofmt"
            Write-Output "  backend-vet              Run go vet across the Go backend"
            Write-Output "  backend-test             Run Go backend unit tests"
            Write-Output "  backend-test-integration Run Go PostgreSQL integration tests (needs TEST_DATABASE_URL)"
            Write-Output "  backend-build            Build Go backend binaries into bin/"
            Write-Output "  backend-migrate-up       Apply pending PostgreSQL migrations"
            Write-Output "  backend-migrate-down     Roll back latest PostgreSQL migration"
            Write-Output "  backend-migrate-status   Print PostgreSQL migration status"
            Write-Output "  demo-fmt                 Format demo service Go source files with gofmt"
            Write-Output "  demo-vet                 Run go vet across demo services"
            Write-Output "  demo-test                Run deterministic demo telemetry smoke tests"
            Write-Output "  demo-build               Build demo service binaries into bin/"
        }
        'env' {
            if (Test-Path '.env') {
                Write-Output '.env already exists; leaving unchanged.'
            } else {
                Copy-Item '.env.example' '.env'
                Write-Output 'Created .env from .env.example'
            }
            New-Item -ItemType Directory -Force -Path 'observability/alertmanager/secrets' | Out-Null
            $tokenPath = 'observability/alertmanager/secrets/webhook-token'
            if (-not (Test-Path $tokenPath)) {
                Copy-Item 'observability/alertmanager/webhook-token.example' $tokenPath
                Write-Output "Created $tokenPath from webhook-token.example"
            }
        }
        'check-env' {
            if (-not (Test-Path '.env.example')) {
                throw 'ERROR: .env.example is missing.'
            }
            Require-DockerCompose
            Write-Output 'Prerequisites look good (docker and docker compose found).'
        }
        'compose-config' {
            Require-DockerCompose
            & docker compose --profile cache --profile observability config -q
            if ($LASTEXITCODE -ne 0) { throw 'docker compose config validation failed.' }
            Write-Output 'docker-compose.yml is valid.'
        }
        'up' {
            & $PSCommandPath -Task check-env
            & $PSCommandPath -Task env
            & docker compose up -d --wait
            if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed.' }
        }
        'up-redis' {
            & $PSCommandPath -Task check-env
            & $PSCommandPath -Task env
            & docker compose --profile cache up -d --wait
            if ($LASTEXITCODE -ne 0) { throw 'docker compose --profile cache up failed.' }
        }
        'up-observability' {
            & $PSCommandPath -Task check-env
            & $PSCommandPath -Task env
            & docker compose --profile observability up -d --wait
            if ($LASTEXITCODE -ne 0) { throw 'docker compose --profile observability up failed.' }
        }
        'down' {
            Require-DockerCompose
            & docker compose --profile cache --profile observability down
            if ($LASTEXITCODE -ne 0) { throw 'docker compose down failed.' }
        }
        'ps' {
            Require-DockerCompose
            & docker compose --profile cache --profile observability ps
        }
        'logs' {
            Require-DockerCompose
            & docker compose --profile cache --profile observability logs -f --tail=100
        }
        'psql' {
            Require-DockerCompose
            & docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
        }
        'redis-cli' {
            Require-DockerCompose
            & docker compose --profile cache exec redis redis-cli
        }
        'reset' {
            Require-DockerCompose
            if (-not $ConfirmReset) {
                Write-Error "REFUSING RESET: This permanently deletes local PostgreSQL and Redis volumes. Re-run with: .\scripts\dev.ps1 reset -ConfirmReset"
                exit 1
            }
            & docker compose --profile cache --profile observability down -v --remove-orphans
            if ($LASTEXITCODE -ne 0) { throw 'docker compose down -v failed.' }
            Write-Output 'Local containers and persistent volumes removed.'
        }
        'verify-hygiene' {
            $pythonCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
            & $pythonCmd scripts/verify_hygiene.py
            if ($LASTEXITCODE -ne 0) { throw 'Hygiene verification failed.' }
        }
        'verify-observability' {
            $pythonCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
            & $pythonCmd scripts/verify_observability.py
            if ($LASTEXITCODE -ne 0) { throw 'Observability validation failed.' }
        }
        'verify-alerting' {
            $pythonCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
            & $pythonCmd scripts/verify_alerting.py
            if ($LASTEXITCODE -ne 0) { throw 'Alerting validation failed.' }
        }
        'backend-fmt' {
            Push-Location 'backend'
            try {
                & gofmt -w .
                if ($LASTEXITCODE -ne 0) { throw 'gofmt failed.' }
            } finally { Pop-Location }
        }
        'backend-vet' {
            Push-Location 'backend'
            try {
                & go vet ./...
                if ($LASTEXITCODE -ne 0) { throw 'go vet failed.' }
            } finally { Pop-Location }
        }
        'backend-test' {
            Push-Location 'backend'
            try {
                & go test -v ./...
                if ($LASTEXITCODE -ne 0) { throw 'go test failed.' }
            } finally { Pop-Location }
        }
        'backend-test-integration' {
            Push-Location 'backend'
            try {
                & go test -tags=integration -count=1 -v ./tests/integration/...
                if ($LASTEXITCODE -ne 0) { throw 'integration tests failed.' }
            } finally { Pop-Location }
        }
        'backend-build' {
            New-Item -ItemType Directory -Force -Path 'bin' | Out-Null
            Push-Location 'backend'
            try {
                & go build -o '..\bin\incidentiq-api.exe' ./cmd/api
                if ($LASTEXITCODE -ne 0) { throw 'go build api failed.' }
                & go build -o '..\bin\incidentiq-migrate.exe' ./cmd/migrate
                if ($LASTEXITCODE -ne 0) { throw 'go build migrate failed.' }
                & go build -o '..\bin\incidentiq-worker.exe' ./cmd/worker
                if ($LASTEXITCODE -ne 0) { throw 'go build worker failed.' }
            } finally { Pop-Location }
        }
        'backend-migrate-up' {
            Push-Location 'backend'
            try {
                & go run ./cmd/migrate up
                if ($LASTEXITCODE -ne 0) { throw 'migrate up failed.' }
            } finally { Pop-Location }
        }
        'backend-migrate-down' {
            Push-Location 'backend'
            try {
                & go run ./cmd/migrate down
                if ($LASTEXITCODE -ne 0) { throw 'migrate down failed.' }
            } finally { Pop-Location }
        }
        'backend-migrate-status' {
            Push-Location 'backend'
            try {
                & go run ./cmd/migrate status
                if ($LASTEXITCODE -ne 0) { throw 'migrate status failed.' }
            } finally { Pop-Location }
        }
        'demo-fmt' {
            Push-Location 'demo'
            try {
                & gofmt -w .
                if ($LASTEXITCODE -ne 0) { throw 'demo gofmt failed.' }
            } finally { Pop-Location }
        }
        'demo-vet' {
            Push-Location 'demo'
            try {
                & go vet ./...
                if ($LASTEXITCODE -ne 0) { throw 'demo go vet failed.' }
            } finally { Pop-Location }
        }
        'demo-test' {
            Push-Location 'demo'
            try {
                & go test -count=1 -v ./...
                if ($LASTEXITCODE -ne 0) { throw 'demo test failed.' }
            } finally { Pop-Location }
        }
        'demo-build' {
            New-Item -ItemType Directory -Force -Path 'bin' | Out-Null
            Push-Location 'demo'
            try {
                & go build -o '..\bin\demo-checkout-api.exe' ./services/checkout-api
                if ($LASTEXITCODE -ne 0) { throw 'build checkout-api failed.' }
                & go build -o '..\bin\demo-orders-service.exe' ./services/orders-service
                if ($LASTEXITCODE -ne 0) { throw 'build orders-service failed.' }
            } finally { Pop-Location }
        }
    }
} finally {
    Pop-Location
}
