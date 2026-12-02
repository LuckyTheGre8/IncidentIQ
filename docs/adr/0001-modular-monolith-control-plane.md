# ADR-0001: Modular Monolith for the Go Control Plane

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

IncidentIQ needs a control plane covering authentication/RBAC, organization tenancy, service catalog, deployments, alert intake, incident lifecycle, deterministic correlation, evidence queries, SLOs, and audit logging. We need strong transactional consistency and low operational overhead for local development and v1 deployment, while keeping module boundaries clean for future extraction if scaling demands it.

## Decision

Implement the Go control plane as a **modular monolith** (`backend/cmd/api` and `backend/cmd/worker`) with explicit internal package boundaries (`auth`, `organizations`, `services`, `deployments`, `alerts`, `incidents`, `correlation`, `evidence`, `notifications`, `slo`, `audit`, `jobs`, `platform`).

## Alternatives Considered

1. **Microservices from day one:** Rejected. Introduces distributed transactions, service-to-service auth overhead, network failure modes, and complex local orchestration without measured scaling justification.
2. **Single unstructured Go package:** Rejected. Causes tight coupling across domains and makes tenant isolation and testing harder to verify.

## Consequences

- **Positive:** Single-transaction consistency across alert persistence, incident updates, outbox/jobs, and audit events; simpler local Docker Compose and Kubernetes deployment; faster refactoring.
- **Negative:** Discipline is required to enforce package boundaries and prevent cross-domain direct table access.
- **Mitigation:** Enforce explicit repository/service interfaces per domain package and test tenant/domain boundaries in CI.
