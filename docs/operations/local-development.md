# Local Development Setup, Reset, and Troubleshooting

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

This guide describes how to start, inspect, stop, and reset the local IncidentIQ development infrastructure from a clean clone.

---

## 1. Prerequisites

- **Git**
- **Docker & Docker Compose v2** (`docker compose version`)
- **Task runner:**
  - **Linux / macOS / Git Bash with Make:** GNU `make`
  - **Windows (PowerShell):** Built-in `powershell` / `pwsh` via [scripts/dev.ps1](../../scripts/dev.ps1)
- **Python 3.12+** (used for repository hygiene checks via [scripts/verify_hygiene.py](../../scripts/verify_hygiene.py))

> **Note:** Go, Python FastAPI, Node/React, and observability services are introduced in later checkpoints (`CP-03` onward). Currently, `docker-compose.yml` manages local **PostgreSQL** (required) and **Redis** (optional `cache` profile).

---

## 2. Clean-Clone Setup

1. **Create your local environment file** (never commit `.env`):
   - Using Make:
     ```sh
     make env
     ```
   - Using PowerShell on Windows:
     ```powershell
     .\scripts\dev.ps1 env
     ```
   - Or manually:
     ```sh
     cp .env.example .env
     ```
   All values in [.env.example](../../.env.example) are safe local-only defaults. Do not place production credentials in `.env`.

2. **Verify prerequisites and Compose configuration:**
   ```sh
   make check-env
   make compose-config
   ```
   On Windows PowerShell:
   ```powershell
   .\scripts\dev.ps1 check-env
   .\scripts\dev.ps1 compose-config
   ```

3. **Start PostgreSQL (core local state store):**
   ```sh
   make up
   ```
   On Windows PowerShell:
   ```powershell
   .\scripts\dev.ps1 up
   ```
   Compose starts `postgres` (`postgres:17-alpine`), binds `127.0.0.1:5432` (configurable via `POSTGRES_PORT`), attaches the named volume `incidentiq_postgres_data`, and waits for the `pg_isready` healthcheck to report `healthy`.

4. **Optionally start Redis (`cache` profile):**
   Redis is optional and non-authoritative in v1. To include it:
   ```sh
   make up-redis
   ```
   Or on Windows PowerShell:
   ```powershell
   .\scripts\dev.ps1 up-redis
   ```
   This starts `redis` (`redis:7.4-alpine`) bound to `127.0.0.1:6379` with named volume `incidentiq_redis_data` and `redis-cli ping` healthcheck.

---

## 3. Common Development Commands

Run `make help` (or `.\scripts\dev.ps1 help`) at any time to list tasks:

| Task | Make | PowerShell | Purpose |
|---|---|---|---|
| List tasks | `make help` | `.\scripts\dev.ps1 help` | Print available tasks |
| Init `.env` | `make env` | `.\scripts\dev.ps1 env` | Copy `.env.example` to `.env` if missing |
| Check tools | `make check-env` | `.\scripts\dev.ps1 check-env` | Verify `docker`, `docker compose`, and `.env.example` |
| Validate Compose | `make compose-config` | `.\scripts\dev.ps1 compose-config` | Validate `docker-compose.yml` syntax |
| Start DB | `make up` | `.\scripts\dev.ps1 up` | Start PostgreSQL and wait until healthy |
| Start DB + Redis | `make up-redis` | `.\scripts\dev.ps1 up-redis` | Start PostgreSQL and optional Redis |
| Stop services | `make down` | `.\scripts\dev.ps1 down` | Stop containers while keeping named volumes |
| Status | `make ps` | `.\scripts\dev.ps1 ps` | Show container and health status |
| Logs | `make logs` | `.\scripts\dev.ps1 logs` | Tail container logs |
| DB shell | `make psql` | `.\scripts\dev.ps1 psql` | Open `psql` inside the `postgres` container |
| Redis shell | `make redis-cli` | `.\scripts\dev.ps1 redis-cli` | Open `redis-cli` inside the `redis` container |
| Reset volumes | `make reset CONFIRM_RESET=yes` | `.\scripts\dev.ps1 reset -ConfirmReset` | **DESTRUCTIVE:** remove containers and volumes |
| Hygiene check | `make verify-hygiene` | `.\scripts\dev.ps1 verify-hygiene` | Verify no `.env` secrets tracked & valid Markdown links |

---

## 4. Stopping vs. Resetting Local Data

### Safe Stop (Preserves Data)

```sh
make down
# or: .\scripts\dev.ps1 down
```

This stops and removes containers while **preserving** the `incidentiq_postgres_data` and `incidentiq_redis_data` named volumes. Your database state remains intact on the next `up`.

### Destructive Reset (Deletes All Local Data)

> **WARNING — PERMANENT DATA LOSS (LOCAL ENVIRONMENT ONLY):**
> Running `reset` executes `docker compose --profile cache down -v --remove-orphans`.
> This **permanently deletes** the `incidentiq_postgres_data` and `incidentiq_redis_data` Docker volumes, destroying **all** local database tables, incidents, alerts, audit records, and cached Redis state. This operation cannot be undone.

To prevent accidental deletion, both runners require explicit confirmation:

- Make:
  ```sh
  make reset CONFIRM_RESET=yes
  ```
- PowerShell:
  ```powershell
  .\scripts\dev.ps1 reset -ConfirmReset
  ```

After resetting, run `make up` (or `.\scripts\dev.ps1 up`) to recreate fresh volumes.

---

## 5. Troubleshooting

### `docker: command not found` or daemon not running
- **Windows:** Install Docker Desktop with the WSL 2 backend enabled (`wsl --install` if WSL is not yet installed), start Docker Desktop, and wait until the engine reports ready.
- **Linux:** Ensure Docker Engine and the `docker compose` v2 plugin are installed and your user can access the Docker socket.

### Port `5432` or `6379` already in use
- Another local PostgreSQL or Redis instance is listening on `127.0.0.1:5432` or `127.0.0.1:6379`.
- Either stop the conflicting local service or override `POSTGRES_PORT` / `REDIS_PORT` in `.env` (and update `DATABASE_URL` / `REDIS_URL` to match).

### Changed `POSTGRES_USER` or `POSTGRES_PASSWORD` in `.env` but auth fails
- PostgreSQL only applies `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `POSTGRES_DB` when initializing an **empty** data volume.
- If you changed credentials after `incidentiq_postgres_data` was already created, either restore the previous credentials in `.env` or perform a destructive reset (`make reset CONFIRM_RESET=yes`) and restart.

### `postgres` or `redis` container stays `unhealthy`
- Inspect logs with `make logs` (or `docker compose logs postgres`).
- Check disk space (`docker system df`) and verify the container has not hit an OOM or permission error on its volume.

### Line-ending warnings (`LF will be replaced by CRLF`) on Windows
- [.editorconfig](../../.editorconfig) enforces `LF` for source files, shell scripts, YAML, and Makefiles.
- If shell scripts or Makefiles fail due to CRLF line endings inside Linux containers, ensure `core.autocrlf` is configured appropriately or re-save affected files with `LF`.
