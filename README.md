# IncidentIQ

**IncidentIQ** is an open-source incident management and observability investigation platform for software services. It ingests alerts from Prometheus/Alertmanager, groups related signals into incidents, correlates telemetry across metrics, logs, traces, and deployments, and provides an advisory, evidence-linked AI investigation workflow.

> **Project status:** **v1.0.0-rc.1** core platform (`CP-01`–`CP-20`, commits `1`–`100`) plus **CP-21** alert quality (`101`–`105`), **CP-22** provider portability (`106`–`110`), and **CP-23** scale, retention, & resilience (`111`–`115`) implemented on `main`. See [v1.0.0-rc.1 Verification Report](docs/releases/v1.0.0-rc.1-verification-report.md) and [CP-23 Load & Resilience Report](docs/testing/cp23-load-and-resilience-report.md) for verified test evidence, caveats, and explicit v1 limitations.

---

## Core Capabilities (v1 Target)

- **Reliable Alert Intake:** Authenticated Alertmanager webhook ingestion with payload validation, stable fingerprinting, idempotent persistence, and durable job processing.
- **Incident Lifecycle Management:** Explicit, audited state machine (`open -> acknowledged -> investigating -> resolved -> closed`) with severity mapping, ownership, and timelines.
- **Deterministic Correlation:** Rule-based alert grouping, service topology dependency mapping, and deployment/change-event proximity correlation.
- **Bounded Evidence Adapters:** Tenant-scoped, time-bounded, redacted queries against Prometheus (metrics), Loki (logs), and Tempo (traces).
- **Advisory AI Investigation:** Separate Python/FastAPI service that analyzes a redacted evidence package and returns schema-validated hypotheses, evidence IDs, uncertainty bands, and read-only verification steps. No autonomous remediation.
- **Reliability Analytics & Simulation:** Documented SLI/SLO compliance, MTTD/MTTA/MTTR metrics, and an isolated Failure Simulation Lab for end-to-end verification.

---

## High-Level Architecture

IncidentIQ uses a **modular monolith** for the Go control plane, a **separate Python AI service**, and **external observability backends** orchestrated via OpenTelemetry:

- **React + TypeScript Web UI:** Operator console for overview, incidents, timeline/evidence inspection, topology, reliability reports, and settings.
- **Go Control Plane (`backend/`):** Owns product state, auth/RBAC, multi-tenant organization boundaries, alert intake, incident lifecycle, correlation, evidence queries, SLOs, and audit logging.
- **PostgreSQL:** Authoritative relational store for product state, idempotency records, durable jobs/outbox, and audit events.
- **Python AI Service (`ai-engine/`):** Stateless, advisory-only investigation service with strict input/output schemas, prompt-injection guardrails, and configurable OpenAI-compatible local inference (e.g., LM Studio) plus deterministic mock provider for tests.
- **Observability Stack (`observability/`):** OpenTelemetry Collector routing OTLP metrics, logs, and traces to Prometheus, Loki, and Tempo, with Alertmanager delivering webhook alerts to IncidentIQ.

See [docs/architecture/system-architecture.md](docs/architecture/system-architecture.md) for system context and container diagrams, and [docs/architecture/v1-scope-and-requirements.md](docs/architecture/v1-scope-and-requirements.md) for explicit v1 scope and non-goals.

---

## Repository Structure

Directories are added incrementally as each component is implemented:

```text
incidentiq/
├── .editorconfig       # Cross-editor formatting defaults
├── .env.example        # Local-only environment template (never commit .env)
├── .github/            # Code ownership, PR templates, and CI workflows
├── .gitignore          # Secret, cache, and build artifact exclusions
├── AGENTS.md           # Authoritative engineering specification and 120-commit roadmap
├── CHANGELOG.md        # Release and milestone history
├── CODE_OF_CONDUCT.md  # Community standards
├── CONTRIBUTING.md     # Contribution workflow, conventions, and quality gates
├── LICENSE             # MIT License
├── Makefile            # Cross-platform task targets (`make help`)
├── README.md           # Project overview and quick-start intent
├── SECURITY.md         # Vulnerability reporting and security boundaries
├── ai-engine/          # Python/FastAPI advisory AI investigation & postmortem service
├── backend/            # Go control-plane API (`cmd/api`), worker (`cmd/worker`), migrations (`cmd/migrate`)
├── demo/               # OTel-instrumented demo services (`checkout-api`, `orders-service`) & Failure Lab
├── deploy/             # Non-root multi-stage Dockerfiles & resource-limited Kubernetes manifests
├── docker-compose.yml  # Primary quick-start orchestration (`postgres`, `app`, `observability`, `demo`)
├── docs/               # Architecture, ADRs, runbooks, backup/restore, security, & release reports
├── frontend/           # React + TypeScript + Vite SRE operator console
├── observability/      # OTel Collector, Prometheus, Alertmanager, Loki, and Tempo configurations
└── scripts/            # Repo hygiene, deployment hardening checks, & CycloneDX SBOM generator
```

---

## Quick-Start & Reproducible End-to-End Demo

Docker Compose is the primary local orchestration path.

1. **Configure local environment (never commit `.env`):**
   ```bash
   cp .env.example .env
   ```
2. **Start PostgreSQL, control plane, AI engine, UI, observability stack, and demo services:**
   ```bash
   docker compose --profile app --profile observability --profile demo up -d --build
   ```
3. **Run the Failure Simulation Lab demo scenario (`http_5xx_spike`):**
   ```bash
   cd demo
   go run ./scenarios -scenario http_5xx_spike -checkout http://127.0.0.1:8090 -orders http://127.0.0.1:8091 -env demo
   ```
4. **Verify detection, evidence, AI investigation, and recovery:**
   - Open `http://127.0.0.1:5173` (or API `http://127.0.0.1:8080/api/v1`).
   - Observe firing alert (`DemoHighHTTPErrorRate`) grouped into an incident on `checkout-api`, inspect collected Prometheus/Loki/Tempo evidence, run an advisory AI investigation and human-reviewable postmortem draft, acknowledge/resolve the incident, and inspect MTTD/MTTA/MTTR & SLO error budget on the Reliability view.
5. **Run all test suites directly without Docker:**
   - Backend Go unit & lint: `cd backend && go vet ./... && go test -count=1 ./...`
   - Backend PostgreSQL integration tests: `cd backend && TEST_DATABASE_URL=... go test -tags=integration -count=1 ./tests/integration/...`
   - AI Engine: `cd ai-engine && python -m pytest -v`
   - Frontend: `cd frontend && npm ci && npm run typecheck && npm test && npm run build`
   - Demo & Failure Lab: `cd demo && go test -count=1 ./...`
   - Static hygiene & deploy hardening: `python scripts/verify_hygiene.py && python scripts/verify_deploy.py`

See [docs/operations/local-development.md](docs/operations/local-development.md) for prerequisites, task reference, destructive reset warnings, and troubleshooting.

---

## Explicit v1 Limitations

- **Advisory AI only:** AI investigations never execute remediation or database/cluster tools; all outputs are hypotheses bounded by verified evidence IDs.
- **No custom TSDB/log store:** IncidentIQ relies on Prometheus, Loki, and Tempo (with separate independent retention configuration) and marks missing metrics as `insufficient_data` or `unavailable`.
- **Single-region & RC container caveat:** Container images and Kubernetes manifests pass static validation (`scripts/verify_deploy.py`) and have GitHub Actions build/Trivy/SBOM workflows, but live Docker Compose / cluster execution awaits a virtualization-enabled Linux/CI environment.

---

## Documentation & Governance

- [v1.0.0-rc.1 Verification Report](docs/releases/v1.0.0-rc.1-verification-report.md)
- [Master Engineering Specification](AGENTS.md)
- [Operational Runbooks](docs/operations/runbooks.md)
- [Backup, Restore, & Schema Upgrades](docs/operations/backup-restore-and-upgrades.md)
- [Failure Simulation Lab Guide](docs/operations/failure-simulation-lab.md)
- [Reliability Metrics, SLOs, & Formulas](docs/architecture/reliability-metrics.md)
- [Local Development Setup & Troubleshooting](docs/operations/local-development.md)
- [Observability Pipeline, Storage & Troubleshooting](docs/operations/observability-stack.md)
- [Alerting Rules & Alertmanager Integration](docs/operations/alerting-pipeline.md)
- [Database Migrations & Upgrade Path](docs/operations/database-migrations.md)
- [Authentication, RBAC & Security Baseline](docs/security/authentication.md)
- [v1 Scope, Users, and Non-Goals](docs/architecture/v1-scope-and-requirements.md)
- [System Architecture & Diagrams](docs/architecture/system-architecture.md)
- [Demo Telemetry Contract](docs/architecture/telemetry-contract.md)
- [Architecture Decision Records (ADRs)](docs/adr/README.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)

---

## License

IncidentIQ is licensed under the [MIT License](LICENSE).
