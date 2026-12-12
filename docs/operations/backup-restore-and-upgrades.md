# Backup, Restore, and Schema Upgrade Procedures

> **Important:** PostgreSQL is the sole authoritative store for IncidentIQ product state, audit events, incidents, SLOs, and notification records. **Prometheus, Loki, and Tempo** retention and backups are managed independently inside those telemetry backends.

---

## 1. PostgreSQL Logical Backup (`pg_dump`)

Run from an operator workstation or scheduled backup job targeting the authoritative PostgreSQL database:

```bash
pg_dump --format=custom --no-owner --no-privileges \
  --dbname="$DATABASE_URL" \
  --file="incidentiq-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Verify archive integrity immediately without modifying any database:

```bash
pg_restore --list incidentiq-*.dump >/dev/null
```

---

## 2. PostgreSQL Restore (`pg_restore`)

**Target environment warning:** Restore into a fresh/staging database first (`incidentiq_restore_verify`) whenever validating backups. Never overwrite a live production database without an approved maintenance window and fresh pre-restore snapshot.

```bash
# 1. Create clean target database
createdb -h <host> -p <port> -U <admin_user> incidentiq_restored

# 2. Restore schema + data in a single transaction where supported
pg_restore --no-owner --no-privileges --exit-on-error \
  --dbname="postgres://<admin_user>@<host>:<port>/incidentiq_restored?sslmode=require" \
  incidentiq-backup.dump

# 3. Verify embedded goose migrations match application version
DATABASE_URL="postgres://<admin_user>@<host>:<port>/incidentiq_restored?sslmode=require" \
  incidentiq-migrate status
```

---

## 3. Schema Upgrade & Rollback Workflow

All schema changes live in `backend/migrations/00001..00011_*.sql` with explicit `-- +goose Up` and `-- +goose Down` sections:

1. **Take pre-upgrade backup** using Section 1 before applying migrations to production.
2. **Check current version:** `incidentiq-migrate status`
3. **Apply pending migrations:** `incidentiq-migrate up`
4. **Verify readiness:** confirm `GET /api/v1/ready` returns `200 OK` and `database` check passes.
5. **Emergency single-step rollback** (only when data loss from down-migration is reviewed and approved): `incidentiq-migrate down` or restore the pre-upgrade dump.

---

## 4. Verified Local Backup & Restore Drill Evidence

- **Drill Date:** 2026-12-12 (executed against local PostgreSQL via `pg_dump.exe` + `pg_restore.exe` and `cmd/migrate`)
- **Procedure Tested:** Migrated a fresh `incidentiq_backup_src` database to all 11 migrations -> seeded an organization, service, incident, and SLO definition -> dumped with `pg_dump --format=custom` -> restored into a fresh `incidentiq_restored` database with `pg_restore --exit-on-error` -> verified `cmd/migrate status` reported all 11 migrations applied and restored table row counts matched (`organizations=1, services=1, incidents=1, slo_definitions=1`).
