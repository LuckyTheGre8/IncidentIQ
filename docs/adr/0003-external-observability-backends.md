# ADR-0003: External Observability Backends via OpenTelemetry

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

IncidentIQ needs metrics, logs, distributed traces, and alert evaluation to investigate incidents, without reinventing a time-series database, log indexer, or trace store.

## Decision

Use **OpenTelemetry (OTLP + Collector)** as the standard telemetry ingestion pipeline, routing signals to **Prometheus** (metrics & alert rules), **Alertmanager** (alert grouping & webhook delivery), **Grafana Loki** (logs with low-cardinality labels), and **Grafana Tempo** (traces). IncidentIQ queries these backends through bounded, read-only adapters and stores only evidence references and selected metadata.

## Alternatives Considered

1. **Store full logs, metrics, and traces inside PostgreSQL:** Rejected. Causes unbounded database growth, poor query performance, and duplicates purpose-built observability engines.
2. **Build custom telemetry ingestion/storage:** Rejected. Explicitly a v1 non-goal and disproportionate to core incident management value.

## Consequences

- **Positive:** Uses industry-standard OSS observability components; keeps PostgreSQL focused on relational product state; supports deep links to Grafana.
- **Negative:** Requires running multiple observability containers in local Compose and handling partial backend unavailability gracefully.
- **Mitigation:** Configure bounded memory/queue limits in the OTel Collector, enforce strict query timeouts/limits in Go adapters, and surface partial/stale evidence states clearly in the UI.
