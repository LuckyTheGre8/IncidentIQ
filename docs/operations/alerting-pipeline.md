# Alerting Rules & Alertmanager Webhook Integration

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

IncidentIQ detects service failures deterministically using Prometheus alert rules and Alertmanager webhook delivery.

---

## 1. Versioned Alert Rules

Rules live in [observability/prometheus/rules/incidentiq-demo-alerts.yml](../../observability/prometheus/rules/incidentiq-demo-alerts.yml) (`group: incidentiq.demo.v1`):

| Alert | Category | Severity | Signal |
|---|---|---|---|
| `DemoServiceDown` | `availability` | `critical` | `demo_service_available == 0` |
| `DemoHighHTTPErrorRate` | `error_rate` | `critical` | 5xx ratio > 5% on `demo_http_requests_total` |
| `DemoHighHTTPLatencyP95` | `latency` | `high` | p95 `demo_http_request_duration_ms_bucket` > 500ms |
| `DemoHighInFlightSaturation` | `saturation` | `high` | `demo_http_in_flight_requests` > 50 |
| `DemoHighHeapMemorySaturation` | `saturation` | `medium` | `demo_runtime_heap_alloc_bytes` > 256 MiB |
| `DemoHighGoroutineSaturation` | `saturation` | `medium` | `demo_runtime_goroutines` > 500 |

---

## 2. Alertmanager Routing & Inhibition

Configured in [observability/alertmanager/alertmanager.yml](../../observability/alertmanager/alertmanager.yml):

- **Grouping:** `group_by: ["alertname", "service_name", "deployment_environment_name"]` so related alerts for one service/failure are grouped together while distinct services remain separate.
- **Timing:** `group_wait: 15s` (`5s` for `severity="critical"`), `group_interval: 1m` (`30s` for critical), `repeat_interval: 1h` (`15m` for critical).
- **Resolved notifications:** `send_resolved: true` ensures Alertmanager delivers both `firing` and `resolved` state transitions to IncidentIQ.
- **Inhibition:** When `DemoServiceDown` (`critical`) is firing for a service/environment, `high`/`medium` symptom alerts on that same service/environment are inhibited.

---

## 3. Webhook Secret Management & Rotation

Alertmanager authenticates to `POST /api/v1/webhooks/alertmanager` using:

```yaml
http_config:
  authorization:
    type: Bearer
    credentials_file: /etc/alertmanager/secrets/webhook-token
```

- **No plaintext secrets in Git:** `observability/alertmanager/secrets/` is gitignored.
- **Local initialization:** `make env` or `.\scripts\dev.ps1 env` copies [observability/alertmanager/webhook-token.example](../../observability/alertmanager/webhook-token.example) to `observability/alertmanager/secrets/webhook-token`. Keep this value aligned with `WEBHOOK_SHARED_SECRET` in `.env`.
- **Rotation:** Update the mounted `webhook-token` secret file (without trailing extra whitespace) and reload Alertmanager (`POST http://127.0.0.1:9093/-/reload` or container restart) alongside updating `WEBHOOK_SHARED_SECRET` on the control plane.
