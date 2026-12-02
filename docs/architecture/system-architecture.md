# IncidentIQ System Architecture

> Authoritative source: [AGENTS.md](../../AGENTS.md)

## 1. System Context Diagram

IncidentIQ sits between instrumented services/observability backends and human responders, turning raw alerts and telemetry into structured, auditable incident investigations.

```mermaid
flowchart LR
    Responder["On-Call / SRE / Admin"] -->|"HTTPS (Browser)"| WebUI["React Web UI"]
    Demo["Monitored & Demo Services"] -->|"OTLP (Metrics, Logs, Traces)"| OTel["OpenTelemetry Collector"]
    OTel -->|"Metrics / Logs / Traces"| Backends["Prometheus, Loki, Tempo"]
    Backends -->|"Firing / Resolved Alerts"| AM["Alertmanager"]
    AM -->|"Authenticated Webhook"| ControlPlane["IncidentIQ Control Plane (Go)"]
    WebUI -->|"REST / JSON (/api/v1)"| ControlPlane
    ControlPlane -->|"Bounded Read-Only Queries"| Backends
    ControlPlane -->|"Redacted Evidence Package"| AIEngine["AI Investigation Service (Python)"]
    AIEngine -->|"OpenAI-Compatible API"| LLM["Local LLM (LM Studio) / Mock"]
```

---

## 2. Container & Module Diagram

IncidentIQ uses a **modular monolith** for the Go control plane, a **separate Python AI service**, PostgreSQL as the authoritative state store, and external observability backends.

```mermaid
flowchart TD
    subgraph Client["Presentation Tier"]
        UI["React + TypeScript + Vite SPA"]
    end

    subgraph Core["IncidentIQ Core"]
        API["Go Control Plane API (cmd/api)<br/>Auth/RBAC, Orgs, Services, Deployments,<br/>Alert Intake, Incidents, Correlation,<br/>Evidence API, SLO, Audit"]
        Worker["Go Background Worker (cmd/worker)<br/>Outbox Processing, Job Leasing,<br/>Notifications, Evidence Enrichment"]
        PG[("PostgreSQL<br/>Product State, Outbox, Jobs,<br/>Audit Events, Idempotency")]
        AI["Python AI Service (FastAPI)<br/>Prompt-Injection Guardrails,<br/>Schema Validation, Provider Adapters"]
    end

    subgraph Observability["Observability & Alerting Pipeline"]
        DemoSvc["Demo / Monitored Services<br/>(OpenTelemetry SDKs)"]
        Collector["OpenTelemetry Collector<br/>(Signal Pipelines & Memory Limiter)"]
        Prom["Prometheus<br/>(Metrics & Alert Rules)"]
        AM["Alertmanager<br/>(Routing, Grouping, Silencing)"]
        Loki["Grafana Loki<br/>(Low-Cardinality Labels)"]
        Tempo["Grafana Tempo<br/>(Distributed Traces)"]
        Grafana["Grafana (Optional Deep Links)"]
    end

    UI -->|"HTTPS / JSON /api/v1"| API
    API <-->|"pgx / Transactions"| PG
    Worker <-->|"FOR UPDATE SKIP LOCKED"| PG
    API -->|"Bounded Evidence Package"| AI
    Worker -->|"Async Investigation / Retry"| AI

    DemoSvc -->|"OTLP"| Collector
    Collector --> Prom
    Collector --> Loki
    Collector --> Tempo

    Prom -->|"Alert Evaluation"| AM
    AM -->|"Authenticated Webhook"| API

    API -->|"PromQL / LogQL / TraceQL<br/>(Bounded & Redacted)"| Prom
    API --> Loki
    API --> Tempo
    UI -.->|"Operator Deep Links"| Grafana
```

---

## 3. Component Responsibilities & Boundaries

| Component | Technology | Owns | Must NOT Do |
|---|---|---|---|
| **Go Control Plane** | Go (`cmd/api`, `cmd/worker`) | Organizations, users/RBAC, services, deployments, alert intake, idempotency, incident lifecycle, deterministic correlation, evidence queries, SLOs, audit log, OpenAPI contract. | Store full raw log streams or trace payloads; allow unauthenticated tenant switching; let LLM output execute commands. |
| **PostgreSQL** | PostgreSQL | Authoritative product state, tenant memberships, alert fingerprints, idempotency records, transactional outbox, durable job queue, append-only audit events. | Act as a time-series metrics DB or full-text log archive. |
| **Python AI Service** | Python + FastAPI | Investigation orchestration, provider abstraction (LM Studio / OpenAI-compatible / deterministic mock), strict input/output schema validation, prompt-injection boundaries. | Connect directly to PostgreSQL, Prometheus, Loki, Tempo, Docker, Kubernetes, or host shells. |
| **React Web UI** | React + TypeScript + Vite | Operator workflows, accessible status/severity/confidence display, timeline & evidence views, topology graph, reliability reports. | Render untrusted logs/annotations as raw HTML; fabricate live data outside explicit demo mode; bypass server-side RBAC. |
| **OTel Collector & Backends** | OTel Collector, Prometheus, Loki, Tempo, Alertmanager | Telemetry collection, metric/log/trace storage, deterministic alert rule evaluation, and upstream alert routing. | Replace IncidentIQ's own idempotent intake and incident grouping rules. |
| **Redis (Optional)** | Redis | Non-authoritative caching or ephemeral rate-limit counters if justified later. | Store authoritative incident state or sole copies of accepted webhook events. |

---

## 4. Alert-to-Investigation Data Flow

```mermaid
sequenceDiagram
    participant Svc as Demo Service
    participant OTel as OTel Collector
    participant Prom as Prometheus
    participant AM as Alertmanager
    participant API as Go Control Plane
    participant DB as PostgreSQL
    participant AI as Python AI Service

    Svc->>OTel: Emit OTLP metrics, logs, traces
    OTel->>Prom: Export metrics
    Prom->>AM: Fire alert rule
    AM->>API: POST /api/v1/webhooks/alertmanager (secret/signature)
    API->>DB: Tx: persist alert_event (fingerprint) + outbox/job
    API-->>AM: 202 Accepted (after durable commit)
    API->>DB: Correlate & create/update incident + timeline
    Note over API,AI: Responder requests AI investigation
    API->>API: Query bounded metrics/logs/traces + redact secrets
    API->>AI: Submit bounded evidence package
    AI-->>API: Validated JSON hypotheses + evidence IDs + uncertainty
    API->>DB: Persist investigation result + audit event
```

---

## 5. Security & Trust Boundaries

1. **Public / Webhook Boundary:** Alertmanager webhook requires rotatable secret/signature verification, strict content-type/body-size limits, and idempotent acceptance before returning `2xx`.
2. **Tenant & RBAC Boundary:** Every API route resolves organization membership and role (`owner`, `admin`, `responder`, `viewer`) server-side; client-supplied tenant IDs are never trusted alone.
3. **Telemetry Query Boundary:** Prometheus, Loki, and Tempo adapters enforce authenticated tenant context, allowlisted services, bounded time ranges, timeouts, result caps, and secret redaction.
4. **AI Untrusted-Data Boundary:** Logs, traces, annotations, runbooks, and commit messages are treated as untrusted data (potential prompt injection). The AI service has no shell, filesystem, database, or infrastructure write access, and its JSON output is strictly schema-validated before storage or display.
