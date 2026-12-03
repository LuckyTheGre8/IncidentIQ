[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'env', 'check-env', 'compose-config', 'up', 'up-redis', 'down', 'ps', 'logs', 'psql', 'redis-cli', 'reset', 'verify-hygiene')]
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
            Write-Output "  up              Start core local infrastructure (PostgreSQL)"
            Write-Output "  up-redis        Start local infrastructure with optional Redis profile"
            Write-Output "  down            Stop local services while preserving persistent volumes"
            Write-Output "  ps              Show status of local Compose services"
            Write-Output "  logs            Tail logs from local Compose services"
            Write-Output "  psql            Open psql shell in the local PostgreSQL container"
            Write-Output "  redis-cli       Open redis-cli shell in the local Redis container"
            Write-Output "  reset           DESTRUCTIVE: delete local containers and volumes (-ConfirmReset)"
            Write-Output "  verify-hygiene  Run repository hygiene and markdown link checks"
        }
        'env' {
            if (Test-Path '.env') {
                Write-Output '.env already exists; leaving unchanged.'
            } else {
                Copy-Item '.env.example' '.env'
                Write-Output 'Created .env from .env.example'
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
            & docker compose --profile cache config -q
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
        'down' {
            Require-DockerCompose
            & docker compose --profile cache down
            if ($LASTEXITCODE -ne 0) { throw 'docker compose down failed.' }
        }
        'ps' {
            Require-DockerCompose
            & docker compose --profile cache ps
        }
        'logs' {
            Require-DockerCompose
            & docker compose --profile cache logs -f --tail=100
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
            & docker compose --profile cache down -v --remove-orphans
            if ($LASTEXITCODE -ne 0) { throw 'docker compose down -v failed.' }
            Write-Output 'Local containers and persistent volumes removed.'
        }
        'verify-hygiene' {
            $pythonCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { 'python3' } else { 'python' }
            & $pythonCmd scripts/verify_hygiene.py
            if ($LASTEXITCODE -ne 0) { throw 'Hygiene verification failed.' }
        }
    }
} finally {
    Pop-Location
}
