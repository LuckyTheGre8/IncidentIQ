# CP-23 Load, Query Optimization, and Resilience Report

This report records reproducible benchmark, load/soak, retention, and recovery drill measurements for IncidentIQ (`CP-23`).

---

## 1. Test Environment & Caveats

- **Date:** 2026-12-15
- **CPU:** Intel(R) Core(TM) Ultra 7 255HX (20 cores / 20 logical processors)
- **OS:** Microsoft Windows 11 Home Single Language (`10.0.26300`)
- **Go Runtime:** `go1.27.4 windows/amd64`
- **Database Engine:** PostgreSQL 19.0 (local Scoop daemon on `127.0.0.1:55433`, started with `-F` (`fsync=off`) for ephemeral integration testing; loopback networking only)
- **Scope Caveat:** Because Docker Desktop / WSL containers were not running on this host during test execution, load and SQL measurements reflect Go HTTP + PostgreSQL loopback latency rather than cross-host networked deployment latency.

---

## 2. Incident Query Optimization & Index Impact (`Commit 111`)

**Command:**

```powershell
$env:TEST_DATABASE_URL = "postgres://postgres@127.0.0.1:55433/incidentiq_test?sslmode=disable"
go test -tags=integration -timeout=60s -count=1 -v -run TestIncidentQueryIndexBaselineVsOptimized ./tests/integration/...
```

**Workload:**

- Seeded `6,000` incidents across 5 statuses and 5 severities for a single tenant in `incidents`, ran `ANALYZE incidents`, and executed `ListIncidents(..., limit=50, offset=0)` (`40` sequential iterations + `EXPLAIN (ANALYZE, BUFFERS)`) both **before** (`00013` schema via `MigrateDownTo(13)`) and **after** (`00014_cp23_perf_indexes.sql` adding `idx_incidents_org_opened_desc`).

**Measured Results:**

| Metric | Baseline (`00013` schema) | Optimized (`00014` schema) | Observed Change |
|---|---|---|---|
| Query Plan | `Seq Scan on incidents` + `top-N heapsort` | `Index Scan using idx_incidents_org_opened_desc` | Eliminated full table scan & heap sort |
| Buffer Pages Touched (`EXPLAIN BUFFERS`) | `267` shared hit (`+1 dirtied/written`) | `4` (`shared hit=2 read=2`) | **-98.5% buffer reads** |
| PostgreSQL Execution Time (`EXPLAIN ANALYZE`) | `3.342 ms` | `0.048 ms` | **~70x faster SQL execution** |
| PostgreSQL Planning Time | `1.723 ms` | `0.214 ms` | **~8x faster planning** |
| Go `pgxpool` Client Latency (`p95`, 40 queries) | `1.1239 ms` | `542.9 µs` | **-51.7% p95 client latency** |

---

## 3. Webhook Burst Load, Idempotency & Backpressure Soak (`Commit 112` & `115`)

**Command:**

```powershell
go test -tags=integration -timeout=120s -count=1 -v -run TestWebhookBurstLoadAndSoakResilience ./tests/integration/...
```

**Workload:**

- Configured `WEBHOOK_RATE_LIMIT_RPS=2000`, `WEBHOOK_RATE_LIMIT_BURST=2000`, `INGESTION_MAX_PENDING_JOBS=1000`.
- **Phase A (Burst Load + Drain):** 4 concurrent HTTP clients posted `25` signed Alertmanager batches × `20` firing alerts (`500` total unique events) while a background worker (`BatchSize=50`) drained `alert_event.process` jobs.
- **Duplicate Replay:** Replayed 5 already-ingested batches (`100` alerts).
- **Phase B (Backpressure Saturation):** Paused worker, filled `jobs` queue to `1,000` `pending` jobs, sent another batch, and queried `GET /api/v1/ops/metrics`.

**Measured Results:**

- **Phase A Throughput:** `500` events ingested in `135 ms` (`3,702.6 events/sec`), batch HTTP latency `p50=15.1825 ms`, `p95=34.9952 ms`, `completed_jobs=500`, `dead_letter=0`.
- **Replay Idempotency:** `deduplicated=100`, `accepted=0`.
- **Backpressure Observability:** Saturated webhook request rejected with `HTTP 503` (`code="backpressure_active"`, `Retry-After: 5`); `GET /api/v1/ops/metrics` returned `backpressure_active=true`, `backpressure_rejected_total=1`, `pending=1000`.

---

## 4. Retention Archival & Recovery Drills (`Commit 113` & `114`)

- **Retention Cleanup (`TestRetentionArchivalPreservesProtectedRecordsIntegration`):** Dry-run reported candidates without deleting (`total_deleted=0`, `protected_skipped=1`); live run archived and pruned `6` expired non-protected records across `idempotency_records`, `outbox_events`, `completed` `jobs`, `notification_deliveries`, and unlinked/closed-incident aged `alert_events`, while preserving **100%** of `audit_events`, open `incidents`, aged alert linked to an open incident (`protected_skipped=1`), `pending` jobs, and `dead_letter` jobs.
- **Worker Crash Lease Drill (`TestWorkerCrashLeaseRecoveryAndBackpressureIntegration`):** Verified a sibling worker (`healthy-worker-2`) respected an active `250 ms` lease held by simulated `crashed-worker-1`, reclaimed the expired lease afterward, and created **1** incident with **0** duplicates.
- **Backup, Restore & Upgrade Drill:** Verified `pg_dump --format=custom` (**115,504 bytes**) -> `pg_restore --exit-on-error` -> forward schema upgrade (`00014 -> 00015`) with all **15/15** migrations `applied` and preserved row counts (`docs/operations/backup-restore-and-upgrades.md`).
