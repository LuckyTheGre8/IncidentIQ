# IncidentIQ

**IncidentIQ** is an open-source incident management and observability investigation platform for software services. It ingests alerts from Prometheus/Alertmanager, groups related signals into incidents, correlates telemetry across metrics, logs, traces, and deployments, and provides an advisory, evidence-linked AI investigation workflow.

> **Project status:** Control plane, PostgreSQL persistence, security baseline, instrumented demo services, detection rules, reliable webhook intake, incident domain/responder workflow, topology/correlation engine, bounded telemetry evidence adapters, advisory AI investigation service, AI safety/evaluation/postmortem drafts, React/TypeScript operator dashboard, durable notification/escalation workflows, SLO/reliability analytics, and Failure Simulation Lab implemented (`CP-01`, `CP-03`–`CP-06`, `CP-09`–`CP-19` complete; `CP-02`, `CP-07`, and `CP-08` Compose/observability/alerting configs added pending Docker runtime validation). Next per [AGENTS.md](AGENTS.md): `CP-20` (release engineering, deployment, and v1 hardening).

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
├── backend/            # Go control-plane API (`cmd/api`, `internal/platform/`)
├── demo/               # OpenTelemetry-instrumented demo services (`checkout-api`, `orders-service`)
├── docker-compose.yml  # Local PostgreSQL and optional Redis services
├── docs/               # Architecture, ADRs, operations, and guides
├── observability/      # OTel Collector, Prometheus, Loki, and Tempo configurations
└── scripts/            # Windows PowerShell dev runner and repo hygiene checks
```

Planned top-level modules (added in upcoming checkpoints): `backend/` (Go), `ai-engine/` (Python/FastAPI), `frontend/` (React/TypeScript), `demo/` (instrumented services & Failure Simulation Lab), `observability/` (OTel, Prometheus, Alertmanager, Loki, Tempo, Grafana), and `deploy/` (Docker & Kubernetes).

---

## Quick-Start Intent

IncidentIQ uses Docker Compose for local development. Local PostgreSQL (required) and optional Redis (`cache` profile) are available now; application services are added in subsequent checkpoints:

1. Create `.env` from `.env.example`: `make env` (or `.\scripts\dev.ps1 env` on Windows PowerShell).
2. Start local PostgreSQL: `make up` (or `.\scripts\dev.ps1 up`; use `up-redis` to also start optional Redis).
3. See [docs/operations/local-development.md](docs/operations/local-development.md) for prerequisites, task reference, destructive reset warnings, and troubleshooting.

---

## Documentation & Governance

- [Master Engineering Specification](AGENTS.md)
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
