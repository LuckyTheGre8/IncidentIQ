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

All schema changes live in `backend/migrations/00001..00015_*.sql` with explicit `-- +goose Up` and `-- +goose Down` sections:

1. **Take pre-upgrade backup** using Section 1 before applying migrations to production.
2. **Check current version:** `incidentiq-migrate status`
3. **Apply pending migrations:** `incidentiq-migrate up`
4. **Verify readiness:** confirm `GET /api/v1/ready` returns `200 OK` and `database` check passes.
5. **Emergency single-step rollback** (only when data loss from down-migration is reviewed and approved): `incidentiq-migrate down` or restore the pre-upgrade dump.

---

## 4. Verified Local Backup & Restore Drill Evidence

- **Drill Date:** 2026-12-12 (executed against local PostgreSQL via `pg_dump.exe` + `pg_restore.exe` and `cmd/migrate`)
- **Procedure Tested:** Migrated a fresh `incidentiq_backup_src` database to all 11 migrations -> seeded an organization, service, incident, and SLO definition -> dumped with `pg_dump --format=custom` -> restored into a fresh `incidentiq_restored` database with `pg_restore --exit-on-error` -> verified `cmd/migrate status` reported all 11 migrations applied and restored table row counts matched (`organizations=1, services=1, incidents=1, slo_definitions=1`).

### 2026-12-15 CP-23 Backup, Restore, Upgrade & Worker Crash Drills

1. **Backup / Restore / Schema Upgrade Drill (PostgreSQL 17, migrations 00001–00015):**
   - Migrated `cp23_drill_src` up to 15 migrations, seeded 1 organization and 1 open incident, rolled back 1 migration (`00015 -> 00014`) via `go run ./cmd/migrate down`, and captured a logical custom-format backup via `pg_dump --format=custom --no-owner --no-privileges` (**115,504 bytes**).
   - Restored cleanly into `cp23_drill_restored` via `pg_restore --exit-on-error`, upgraded forward to migration `00015` via `go run ./cmd/migrate up`, and verified `go run ./cmd/migrate status` showed all **15/15** migrations `applied` with `organizations=1`, `incidents=1`, and `retention_archive_batches` present.
2. **Worker Mid-Lease Crash Recovery Drill (`TestWorkerCrashLeaseRecoveryAndBackpressureIntegration`):**
   - Ingested an alert job and simulated worker crash after claiming (`crashed-worker-1`, `250ms` lease).
   - Confirmed healthy sibling `healthy-worker-2` respected active lease (`0` jobs stolen mid-lease), reclaimed the expired lease after expiration, processed the outbox event idempotently, and created **1** incident with **0** duplicates.
3. **Retention & Protected Data Safety Drill (`TestRetentionArchivalPreservesProtectedRecordsIntegration`):**
   - Verified dry-run vs live pass pruned **6** expired/archived records (`idempotency_records`, old `published` `outbox_events`, old `completed` `jobs`, old `sent` `notification_deliveries`, and unlinked/closed-incident aged `alert_events`) while skipping **1** aged alert linked to an open incident and preserving **100%** of `audit_events`, open `incidents`, `pending` jobs, and `dead_letter` jobs.
