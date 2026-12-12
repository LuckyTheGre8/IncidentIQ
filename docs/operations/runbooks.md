# IncidentIQ Operational Runbooks

Every command below states its target environment. Destructive operations require explicit human operator confirmation and must never run unattended.

---

## 1. API Startup / Readiness Failure
- **Symptoms:** `/api/v1/ready` returns `503` or `incidentiq-api` exits immediately on startup.
- **Safe Checks:** Inspect structured logs for config validation errors (`LOCAL_DEV_AUTH_ENABLED=false` required in production, 32+ char secrets, valid `DATABASE_URL`) and check PostgreSQL reachability.
- **Recovery:** Verify Secret values in `incidentiq-secrets` (Kubernetes) or `.env` (local Compose), ensure migrations completed via `incidentiq-migrate status`, then restart API.

## 2. PostgreSQL Unavailable, Migration Failed, or Pool Exhausted
- **Symptoms:** Readiness fails (`database check failed`), SQL timeouts, or `dirty` goose migration version.
- **Safe Checks:** Run `incidentiq-migrate status` against target `DATABASE_URL`; inspect `pg_stat_activity` for lock contention.
- **Recovery:** Fix failed migration issue before re-running `incidentiq-migrate up`. If restoring from backup, follow [backup-restore-and-upgrades.md](backup-restore-and-upgrades.md).

## 3. OpenTelemetry Collector Cannot Export Telemetry
- **Symptoms:** Elevated Collector dropped/refused spans or metrics/logs absent from Prometheus/Loki/Tempo.
- **Safe Checks:** Hit Collector zpages/health endpoint (`http://127.0.0.1:13133`), inspect Collector logs for backend DNS/HTTP errors.
- **Recovery:** Verify downstream `prometheus`, `loki`, `tempo` services are healthy; bounded `memory_limiter` and retry queues preserve Collector stability while backends recover.

## 4. Prometheus Rules Not Loading or Alerts Not Firing
- **Symptoms:** Expected `DemoHighHTTPErrorRate` or `DemoServiceDown` rule absent in `/api/v1/rules`.
- **Safe Checks:** Run `python3 scripts/verify_alerting.py` and inspect `observability/prometheus/rules/incidentiq-demo-alerts.yml`.
- **Recovery:** Correct rule syntax and reload Prometheus via `POST http://127.0.0.1:9090/-/reload` (local dev only).

## 5. Alertmanager Webhook Delivery Failing
- **Symptoms:** Alertmanager `alertmanager_notifications_failed_total` rising; incidents not opening.
- **Safe Checks:** Check `observability/alertmanager/secrets/webhook_token` matches `WEBHOOK_SHARED_SECRET` (or source bearer secret), and inspect API logs for `401`/`413`/`429`.
- **Recovery:** Rotate/sync secret files cleanly; verify replay protection clock skew (`<= 5m`).

## 6. Loki / Tempo / Prometheus Evidence Query Timeout
- **Symptoms:** `POST /incidents/{id}/evidence` persists `status = "partial"` or `"unavailable"`.
- **Safe Checks:** Check downstream backend health endpoints and `EVIDENCE_QUERY_TIMEOUT` (`5s` default).
- **Recovery:** Narrow query window (`start`..`end` <= 2h); note partial/unavailable telemetry never drops the incident.

## 7. Durable Job Backlog, Repeated Retries, or Dead Letters
- **Symptoms:** `jobs` rows stuck `pending`/`dead_letter`; alerts or notifications delayed.
- **Safe Checks:** Query `SELECT job_type, status, COUNT(*), MIN(created_at) FROM jobs GROUP BY 1,2;` and inspect `last_error`.
- **Recovery:** Confirm `incidentiq-worker` is running; fix downstream cause and replay failed alert/notification items explicitly.

## 8. AI Provider Unavailable, Timeout, or Invalid Output
- **Symptoms:** `POST /incidents/{id}/investigations` returns `503`/`502` and persists `status = "unavailable"` or `"failed"`.
- **Safe Checks:** Verify `ai-engine` `/ready`, `AI_PROVIDER`, `LLM_BASE_URL`, and LM Studio process responsiveness.
- **Recovery:** Switch temporarily to `AI_PROVIDER=mock` or fix local model server; core incident management continues working in no-AI mode.

## 9. Notification Provider Failing or Rate Limiting
- **Symptoms:** `GET /api/v1/notifications/deliveries` shows `retrying` or `dead_letter` with `last_error`.
- **Safe Checks:** Confirm destination is enabled and `NOTIFICATION_SECRET_KEY` matches the key used to encrypt `secret_ciphertext`.
- **Recovery:** Fix SMTP/webhook destination, then trigger `POST /api/v1/notifications/deliveries/{deliveryID}/retry`.

## 10. Failure Simulation Lab Target Lock / Cleanup
- **Symptoms:** Demo checkout-api returning injected 500s or latency after aborted test run.
- **Safe Checks:** `GET /_lab/faults` on demo `checkout-api` / `orders-service`.
- **Recovery:** Call `DELETE /_lab/faults` (or wait <= 60s for automatic `ttl_seconds` expiry).
