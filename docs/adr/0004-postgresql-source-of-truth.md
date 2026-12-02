# ADR-0004: PostgreSQL as Authoritative State and Durable Job Store

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Webhook ingestion and incident state transitions require at-least-once delivery tolerance, idempotency, transactional outbox guarantees, and multi-tenant isolation without introducing unnecessary distributed infrastructure (such as Kafka) in v1.

## Decision

Use **PostgreSQL** (`pgx` driver + a single consistent migration tool) as the single authoritative store for product state, tenant memberships, alert fingerprints, idempotency records, append-only audit events, transactional outbox rows, and durable worker jobs (via `FOR UPDATE SKIP LOCKED` leasing). Redis is optional and strictly non-authoritative.

## Alternatives Considered

1. **Introduce Kafka/RabbitMQ + separate worker state store:** Rejected. Adds operational complexity and split-brain failure modes between DB state and message broker state.
2. **Use Redis as primary job queue:** Rejected. Redis loss or eviction could lose accepted webhook events or job state.

## Consequences

- **Positive:** Atomic writes across domain tables, idempotency constraints, and outbox/job rows in one database transaction; simpler local setup and backup/restore.
- **Negative:** High-throughput job polling must be bounded and indexed carefully.
- **Mitigation:** Track queue depth and queue age metrics, use `FOR UPDATE SKIP LOCKED`, and verify query plans with `EXPLAIN`.
