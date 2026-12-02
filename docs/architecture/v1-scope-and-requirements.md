# IncidentIQ v1 Scope, Users, and Requirements

> Authoritative source: [AGENTS.md](../../AGENTS.md)

## 1. Product Definition

**IncidentIQ** is an open-source incident management and investigation platform for software services. It receives alerts and telemetry from an instrumented environment, groups related signals into incidents, helps responders inspect evidence across metrics, logs, traces, and deployments, provides evidence-linked root-cause hypotheses, tracks incident response, and produces postmortems and reliability reports.

---

## 2. Primary Users & Roles

| Persona | Primary Needs | Default Role(s) |
|---|---|---|
| **On-Call Engineer** | Understand impact, blast radius, timeline, and likely causes quickly during active incidents; acknowledge, investigate, and resolve incidents. | `responder` |
| **Service Owner** | Track service health, alert history, upstream/downstream dependencies, ownership metadata, runbooks, and reliability trends. | `responder`, `admin` |
| **SRE / Platform Engineer** | Evaluate alert quality, define SLIs/SLOs, monitor error budgets and MTTD/MTTA/MTTR, and verify operational readiness. | `responder`, `admin` |
| **Organization Administrator** | Manage users, role memberships, service configuration, data retention, integrations, and security audit history. | `admin`, `owner` |
| **Read-Only Stakeholder** | View incident status, timelines, and reliability reports without mutating operational state. | `viewer` |

Every tenant-scoped operation enforces organization membership and role checks server-side.

---

## 3. Core User Journey (v1)

1. A demo or monitored service emits metrics, logs, and distributed traces via OpenTelemetry (OTLP).
2. The OpenTelemetry Collector routes telemetry signals to Prometheus (metrics), Loki (logs), and Tempo (traces).
3. Prometheus evaluates deterministic alert rules; Alertmanager groups/routes alerts and delivers an authenticated webhook to IncidentIQ.
4. IncidentIQ authenticates and validates the webhook, derives a stable fingerprint, persists the alert event idempotently, and creates or updates an incident using explicit grouping rules.
5. A responder opens the incident in the React UI and inspects alert context, service ownership, recent deployment markers, bounded metric summaries, redacted log excerpts, and trace links.
6. The responder requests an AI investigation. The Go control plane builds a bounded, redacted evidence package and submits it to the Python AI service.
7. The AI service returns structured hypotheses, supporting/contradicting evidence IDs, explicit uncertainty bands, and read-only verification steps. The responder remains responsible for all decisions.
8. The responder acknowledges, assigns, updates, resolves, and closes the incident. Every transition is validated and recorded in the audit log and incident timeline.
9. IncidentIQ computes SLO compliance, error budgets, and MTTD/MTTA/MTTR from recorded lifecycle timestamps and generates a human-reviewable postmortem draft.

---

## 4. Explicit v1 Scope

- **Control Plane (Go):** Modular monolith exposing `/api/v1` REST/JSON endpoints with OpenAPI documentation, PostgreSQL persistence, durable outbox/job leasing, OIDC auth (plus gated local dev auth), RBAC, and OpenTelemetry self-instrumentation.
- **AI Investigation Service (Python + FastAPI):** Independent, stateless, advisory-only service with schema-validated input/output, prompt-injection guardrails, secret redaction, configurable OpenAI-compatible local provider (LM Studio), and a deterministic mock provider for testing.
- **Frontend (React + TypeScript + Vite):** Accessible operator console covering Overview, Incidents, Incident Detail, Services, Topology, Reliability, and Settings.
- **Observability & Detection:** Docker Compose local stack with OTel Collector, Prometheus, Alertmanager, Loki, Tempo, and optional Grafana deep links.
- **Failure Simulation Lab:** Isolated demo services, traffic generator, and bounded deterministic failure scenarios (HTTP errors, service crash, latency/CPU/memory stress, DB dependency failure).
- **Deployment & Quality:** Reproducible Docker Compose quick-start, validated Kubernetes manifests, CI pipelines, SBOM generation, and dependency/container scanning.

---

## 5. Explicit v1 Non-Goals

The following are **explicitly out of scope** for v1:

- Replacing Prometheus, Loki, Tempo, Grafana, Alertmanager, or OpenTelemetry.
- Building a general-purpose log storage engine, metrics TSDB, or trace database.
- Executing autonomous production remediation or arbitrary runbooks.
- Claiming that LLM output is a confirmed root cause.
- Building a SaaS billing system, public plugin marketplace, mobile app, or multi-region control plane.
- Supporting every cloud provider, Kubernetes distribution, notification provider, or telemetry protocol.
- Implementing ML anomaly detection before deterministic alerting and correlation are reliable.

---

## 6. v1 Success Criteria

v1 is complete only when a new developer can clone the repository, follow documented prerequisites, start the local stack, trigger a known failure in the isolated demo environment, observe the resulting incident, inspect correlated evidence, request an AI investigation, resolve the incident, and run the automated test suite.

Specifically, v1 must demonstrate:

1. A coherent, documented architecture and OpenAPI contract.
2. Reliable webhook/event ingestion with idempotency, retry handling, and dead-letter visibility.
3. Tenant- and role-aware access control tested for cross-tenant isolation.
4. Evidence-linked AI output with explicit uncertainty and zero autonomous execution.
5. Reproducible local Compose deployment and a documented, validated Kubernetes deployment path.
6. Unit, integration, contract, end-to-end, security, and baseline performance test coverage.
