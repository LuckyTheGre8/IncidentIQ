# Failure Simulation Lab Guide

The IncidentIQ Failure Simulation Lab enables repeatable fault injection and load generation strictly inside the isolated `demo` / `test` environment.

## Safety Boundaries
- Fault injection routes (`GET`/`POST`/`DELETE /_lab/faults`) return `403 Forbidden` unless both `DEMO_LAB_ENABLED=true` and `ENVIRONMENT` is `demo` or `test`.
- `ValidateDemoTarget` blocks any target outside loopback (`127.0.0.1`, `localhost`, `::1`) or isolated demo container hosts (`checkout-api`, `orders-service`, `demo-*`). Production or external targets are rejected.
- Every fault automatically expires (`ttl_seconds <= 60`), CPU stress is capped at `<= 10s`, heap stress at `<= 64 MB`, and latency at `<= 5000ms`.

## Scenarios
| ID | Trigger | Expected Detection Rule | Expected Evidence | Recovery |
|---|---|---|---|---|
| `http_5xx_spike` | `http_500_rate=1.0` on `checkout-api` | `DemoHighHTTPErrorRate` | Prometheus, Loki, Tempo | `DELETE /_lab/faults` |
| `service_crash_unavailable` | `simulated_crash=true` on `orders-service` | `DemoServiceDown` | Prometheus, Loki, Tempo | `DELETE /_lab/faults` |
| `high_latency_p99` | `latency_ms=250` on `orders-service` | `DemoHighHTTPLatencyP95` | Prometheus, Tempo | `DELETE /_lab/faults` |
| `resource_cpu_memory_stress` | `cpu_duration_sec=2, memory_mb=16` | `DemoHighHeapMemorySaturation` | Prometheus, Loki | Auto-TTL or `DELETE /_lab/faults` |
| `database_dependency_failure` | `db_failure_mode=unavailable` on `orders-service` | `DemoHighHTTPErrorRate` | Prometheus, Loki, Tempo | `DELETE /_lab/faults` |
