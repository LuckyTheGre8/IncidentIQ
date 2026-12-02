# Architecture Decision Records (ADRs)

Material architectural decisions for IncidentIQ are recorded here, including context, alternatives considered, and trade-offs.

## Index

| ID | Title | Status |
|---|---|---|
| [0001](0001-modular-monolith-control-plane.md) | Modular Monolith for the Go Control Plane | Accepted |
| [0002](0002-separate-advisory-ai-service.md) | Separate Advisory-Only Python AI Investigation Service | Accepted |
| [0003](0003-external-observability-backends.md) | External Observability Backends via OpenTelemetry | Accepted |
| [0004](0004-postgresql-source-of-truth.md) | PostgreSQL as Authoritative State and Durable Job Store | Accepted |

## Adding a New ADR

1. Copy the structure of an existing ADR (`Context`, `Decision`, `Alternatives Considered`, `Consequences`).
2. Use a zero-padded 4-digit prefix (`0005-short-title.md`).
3. Update the index table above.
