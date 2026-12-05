# Observability Pipeline, Storage, and Troubleshooting

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

IncidentIQ routes metrics, logs, and distributed traces from instrumented services through the **OpenTelemetry Collector** to **Prometheus**, **Grafana Loki**, and **Grafana Tempo** without custom storage engines.

---

## 1. Signal Flow

```mermaid
flowchart LR
    Svc["Instrumented Services<br/>(checkout-api, orders-service, control-plane)"] -->|"OTLP gRPC :4317 / HTTP :4318"| Collector["OpenTelemetry Collector<br/>memory_limiter -> batch -> queues"]
    Collector -->|"OTLP/HTTP (/api/v1/otlp)"| Prom["Prometheus :9090<br/>(7d / 2GB TSDB)"]
    Collector -->|"OTLP/HTTP (/otlp)"| Loki["Grafana Loki :3100<br/>(TSDB v13, 168h retention)"]
    Collector -->|"OTLP gRPC (:4317)"| Tempo["Grafana Tempo :3200<br/>(Local blocks, 168h retention)"]
```

Start the local observability profile alongside PostgreSQL:

```sh
docker compose --profile observability up -d --wait
```

Or via Make / PowerShell (`up-observability`):

```sh
make up-observability
# Windows: .\scripts\dev.ps1 up-observability
```

---

## 2. Collector Memory, Batching & Queue Limits

Configured in [observability/otel-collector/otel-collector-config.yaml](../../observability/otel-collector/otel-collector-config.yaml):

| Setting | Value | Purpose |
|---|---|---|
| `memory_limiter` | `limit_mib: 400`, `spike_limit_mib: 100`, `check_interval: 1s` | Sheds load before OOM under telemetry spikes |
| `batch` | `timeout: 2s`, `send_batch_size: 1024`, `send_batch_max_size: 2048` | Bounds batch memory and export payload size |
| `sending_queue` | `enabled: true`, `num_consumers: 4`, `queue_size: 2000` | Smooths transient backend hiccups without unbounded buffering |
| `retry_on_failure` | `initial_interval: 2s`, `max_interval: 30s`, `max_elapsed_time: 120s` | Bounded exponential backoff before dropping and incrementing failure metrics |

Collector health and self-telemetry are exposed locally on `127.0.0.1:13133` (health extension) and `127.0.0.1:8888/metrics` (scraped by Prometheus job `otel-collector`).

---

## 3. Loki Low-Cardinality Label Strategy

Configured in [observability/loki/loki-config.yaml](../../observability/loki/loki-config.yaml):

- **Indexed stream labels (`default_resource_attributes_as_index_labels`):** ONLY `service.name`, `service.namespace`, and `deployment.environment.name`.
- **Structured Metadata (`allow_structured_metadata: true`, TSDB schema `v13`):** High-cardinality fields such as `trace_id`, `span_id`, `deployment.id`, `order_id`, and `request_id` are stored as structured metadata or JSON fields (capped at `64` entries / `64KB`), preventing Loki index explosion.

---

## 4. Storage Volumes & Retention Profiles

| Backend | Image Tag | Named Volume | Retention Profile |
|---|---|---|---|
| **Prometheus** | `prom/prometheus:v3.13.0` | `incidentiq_prometheus_data` | `7d` time limit, `2GB` TSDB size cap |
| **Loki** | `grafana/loki:3.7.11` | `incidentiq_loki_data` | `168h` (7 days), compactor enabled |
| **Tempo** | `grafana/tempo:3.1.0` | `incidentiq_tempo_data` | `168h` (7 days) block retention, `5MB` max trace size |

All Compose ports bind strictly to `127.0.0.1`.

---

## 5. Verifying Queries in Each Backend

1. **Prometheus (`127.0.0.1:9090`):**
   ```sh
   curl -s "http://127.0.0.1:9090/api/v1/query?query=demo_http_requests_total"
   ```
2. **Loki (`127.0.0.1:3100`):**
   ```sh
   curl -s -G "http://127.0.0.1:3100/loki/api/v1/query_range" \
     --data-urlencode 'query={service_name="checkout-api"}'
   ```
3. **Tempo (`127.0.0.1:3200`):**
   ```sh
   curl -s "http://127.0.0.1:3200/api/search?tags=service.name%3Dcheckout-api"
   # Fetch specific trace by ID:
   curl -s "http://127.0.0.1:3200/api/traces/<TRACE_ID>"
   ```

---

## 6. Troubleshooting Broken Backend Behavior

When Prometheus, Loki, or Tempo is stopped, unreachable, or rejecting payloads:

1. **Check Collector self-metrics (`127.0.0.1:8888/metrics`):**
   - Watch `otelcol_exporter_send_failed_spans_total`, `otelcol_exporter_send_failed_metric_points_total`, and `otelcol_exporter_send_failed_log_records_total`.
   - Watch `otelcol_exporter_queue_size` vs `otelcol_exporter_queue_capacity` to spot queue saturation.
2. **Inspect Collector logs:**
   ```sh
   docker compose --profile observability logs -f otel-collector
   ```
   Exporter connection refused / `4xx` / `5xx` errors are logged explicitly with exporter name (`otlphttp/prometheus`, `otlphttp/loki`, `otlp/tempo`).
3. **Check backend readiness:**
   - `http://127.0.0.1:9090/-/ready` (Prometheus)
   - `http://127.0.0.1:3100/ready` (Loki)
   - `http://127.0.0.1:3200/ready` (Tempo)
   - `http://127.0.0.1:13133/` (OTel Collector)
