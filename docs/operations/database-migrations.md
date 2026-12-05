# Database Migrations and Upgrade Path

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

IncidentIQ uses **PostgreSQL** (`pgx/v5`) as its authoritative state store and **embedded SQL migrations** managed consistently with **goose v3** ([backend/migrations/](../../backend/migrations/embed.go)).

---

## 1. Migration CLI (`cmd/migrate`)

Run migrations against the target `DATABASE_URL` environment variable:

```sh
# Linux / macOS (via Makefile)
make backend-migrate-status
make backend-migrate-up
make backend-migrate-down
```

```powershell
# Windows PowerShell (via scripts/dev.ps1)
.\scripts\dev.ps1 backend-migrate-status
.\scripts\dev.ps1 backend-migrate-up
.\scripts\dev.ps1 backend-migrate-down
```

Or invoke directly from `backend/`:

```sh
go run ./cmd/migrate status
go run ./cmd/migrate up
go run ./cmd/migrate down
```

---

## 2. Upgrade & Rollback Rules

1. **Single migration tool:** All schema changes live in `backend/migrations/NNNNN_<description>.sql` using `-- +goose Up` and `-- +goose Down`.
2. **Forward & reversible:** Every migration includes a tested `-- +goose Down` rollback section (`MigrateDown` / `MigrateDownTo`).
3. **UTC timestamps:** Store all timestamps as `TIMESTAMPTZ` with session `timezone=UTC`.
4. **Tenant isolation in schema:** Tenant-owned tables include `organization_id` and composite unique keys `(organization_id, id)` so cross-table foreign keys enforce tenant boundaries at the SQL layer.
5. **Pre-upgrade backup:** Before running `up` or `down` on any shared or persistent environment, take a `pg_dump` backup first.

---

## 3. Running Integration Tests Against PostgreSQL

Integration tests create and drop an isolated temporary database on the PostgreSQL server identified by `TEST_DATABASE_URL`:

```powershell
$env:TEST_DATABASE_URL = "postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable"
.\scripts\dev.ps1 backend-test-integration
```
