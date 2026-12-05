# IncidentIQ Demo Telemetry Contract (v1)

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

All instrumented demo services (`checkout-api`, `orders-service`) emit OpenTelemetry metrics, logs, and distributed traces following a consistent v1 telemetry contract.

---

## 1. Consistent Resource Attributes

Every OTLP span, metric, and log record carries these immutable resource attributes:

| Attribute | Env Override | Default |
|---|---|---|
| `service.name` | Service binary identity | `checkout-api` / `orders-service` |
| `service.namespace` | `SERVICE_NAMESPACE` | `incidentiq-demo` |
| `service.version` | `SERVICE_VERSION` | `0.1.0` |
| `deployment.environment.name` | `DEPLOYMENT_ENVIRONMENT` | `demo` |
| `deployment.id` | `DEPLOYMENT_ID` | `deploy-local-001` |
| `vcs.commit.sha` | `DEPLOYMENT_COMMIT` | `local-dev` |
| `service.owner` | `SERVICE_OWNER` | `demo-platform` |
| `telemetry.contract.version` | Fixed | `v1` |

Each service also exposes `GET /metadata` returning this metadata as JSON and emits a traced `deployment.marker` span + correlated `deployment_marker` log at startup.

---

## 2. Distributed Trace Propagation

- Propagation format: **W3C TraceContext** (`traceparent`, `tracestate`) and **W3C Baggage**.
- `checkout-api` extracts incoming trace context, starts child span `checkout.validate_cart`, and propagates context to `orders-service` via `otelhttp` client transport.
- `orders-service` extracts incoming trace context, starts child spans `orders.process_order` and `orders.store.create` / `orders.db.insert`, preserving a single end-to-end `trace_id`.

---

## 3. Correlated Logs & Low-Cardinality Labels

- Structured JSON logs automatically include:
  - `service.name`, `service.version`, `deployment.environment`, `deployment.id`
  - `trace_id`, `span_id`, `trace_flags` whenever emitted inside an active trace span.
- **Loki / Prometheus Cardinality Rule:** High-cardinality values (`trace_id`, `span_id`, `order_id`, `request_id`) are **never** attached as metric attributes or Loki stream index labels; they live only in structured log JSON fields and trace spans.

---

## 4. Service Metrics

| Metric | Type | Low-Cardinality Attributes |
|---|---|---|
| `demo.http.requests_total` | Counter | `service.name`, `deployment.environment`, `http.request.method`, `http.route`, `status_class` |
| `demo.http.request_duration_ms` | Histogram (`ms`) | `service.name`, `deployment.environment`, `http.request.method`, `http.route`, `status_class` |
| `demo.orders.processed_total` | Counter | `service.name`, `deployment.environment`, `outcome` (`success` \| `error`) |
