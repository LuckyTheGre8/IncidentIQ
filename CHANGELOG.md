# Changelog

All notable changes to IncidentIQ will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Master engineering specification and implementation roadmap in `AGENTS.md`.
- Initial repository foundation (`README.md`, `LICENSE`, `CHANGELOG.md`, architecture docs, ADRs, governance, and repo-hygiene workflow).
- Local developer environment foundation: `.editorconfig`, `.gitignore`, `.env.example`, `Makefile`, `scripts/dev.ps1`, `scripts/verify_hygiene.py`, `docker-compose.yml` (PostgreSQL 17 and optional Redis 7.4 with healthchecks and named volumes), and `docs/operations/local-development.md`.
- Go control-plane foundation (`backend/`): versioned `/api/v1` router, validated environment configuration with fail-closed production checks, structured JSON logging with secret redaction, request IDs and JSON error envelopes, distinct liveness (`/api/v1/health`) and readiness (`/api/v1/ready`) handlers, HTTP timeouts, graceful shutdown, unit/lifecycle tests, and `backend-ci.yml`.
- Persistence, tenancy, and durable jobs (`CP-04`): `pgx/v5` connection pool, embedded `goose/v3` SQL migrations (`cmd/migrate` & `backend/migrations/`), tenant-scoped repositories (`organizations`, `services`, `alerts`, `incidents`, append-only `audit`, transactional `outbox_events`, and `FOR UPDATE SKIP LOCKED` durable `jobs`), PostgreSQL readiness integration, and comprehensive DB integration tests.
- Authentication, authorization, and security baseline (`CP-05`): production OIDC Bearer verifier (`go-oidc/v3`), strictly gated development-only HMAC local auth (`LocalDevAuthenticator`), RBAC enforcement (`owner`, `admin`, `responder`, `viewer`) with server-verified tenant memberships, `/api/v1/me`, protected `/services`/`/incidents`/`/audit` routes, constant-time/HMAC webhook verification with replay protection, secret redaction helpers, bounded token-bucket rate limiting, and security/isolation tests.
- Instrumented demo services and telemetry contract (`CP-06`): OpenTelemetry-instrumented `checkout-api` and `orders-service` (`demo/`) emitting correlated OTLP traces (W3C `traceparent` propagation across services), low-cardinality RED/domain metrics, structured JSON logs with `trace_id`/`span_id`, deployment markers and `/metadata`, `docs/architecture/telemetry-contract.md`, and deterministic healthy-traffic telemetry smoke tests.
- Observability stack configuration (`CP-07`): OpenTelemetry Collector (`0.166.0`) OTLP gRPC/HTTP receivers with `memory_limiter`, `batch`, bounded queues, and retries; Prometheus (`v3.13.0`) OTLP metrics ingestion (`7d`/`2GB` retention); Grafana Loki (`3.7.11`) OTLP logs with low-cardinality index labels + TSDB v13 structured metadata (`168h` retention); Grafana Tempo (`3.1.0`) traces (`168h` retention); `docs/operations/observability-stack.md`; `scripts/verify_observability.py`; and `.github/workflows/observability-ci.yml`.
- Metrics, alert rules, and Alertmanager integration (`CP-08`): RED & resource saturation metrics in `demo/pkg/telemetry/metrics.go`, versioned Prometheus alert rules (`observability/prometheus/rules/incidentiq-demo-alerts.yml`), Alertmanager (`v0.35.1`) routing/grouping/inhibition with `credentials_file`-based webhook auth (`observability/alertmanager/`), Alertmanager v4 payload schema/fingerprint contract & tests (`backend/internal/alerts/`), sample firing/resolved payloads, `scripts/verify_alerting.py`, and `docs/operations/alerting-pipeline.md`.
