# Reliability Metrics, SLOs, and Incident Analytics Definitions

This document defines the exact formulas, authoritative timestamp sources, missing-data behavior, exclusions, and burn-rate rules used by IncidentIQ's SLO engine (`backend/internal/slo`) and analytics engine (`backend/internal/analytics`).

---

## 1. Service Level Indicators (SLIs) & Error Budgets

### Supported SLI Types
| `sli_type` | Data Source | Definition | Missing-Data Rule |
|---|---|---|---|
| `availability` | Prometheus (`good / total` requests, non-5xx ratio) | `observed_percent = (good_events / total_events) * 100` | If Prometheus is unconfigured or `total_events == 0`, returns `data_status = "insufficient_data"` and `observed_percent = null`. Never implies 100% reliability without samples. |
| `latency_p99` | Prometheus (`http_request_duration` under `latency_threshold_ms`) | `observed_percent = (fast_events / total_events) * 100` | Returns `insufficient_data` if Prometheus is unconfigured or `total_events == 0`. |
| `incident_free_time` | PostgreSQL `incidents` (`opened_at`, `resolved_at`, `closed_at`) | Merges overlapping incident intervals clipped to `[window_start, window_end]`; `observed_percent = ((window_minutes - outage_minutes) / window_minutes) * 100` | Reports actual recorded incident intervals; unrecorded failures outside alerting are outside scope (`data_status = "ok"` for recorded incidents, noting observation limit). |

### Error Budget & Burn-Rate Formulas
Given `target_percent` $T \in (0, 100]$ and rolling window length $W = \text{window\_days} \times 1440$ minutes:
- `error_budget_fraction` $= 1 - \frac{T}{100}$
- `error_budget_minutes` $= W \times \text{error\_budget\_fraction}$
- `consumed_fraction` $= \frac{1 - (\text{observed\_percent} / 100)}{\text{error\_budget\_fraction}}$ (for $T < 100$)
- `error_budget_remaining_minutes` $= \text{error\_budget\_minutes} \times (1 - \text{consumed\_fraction})$
- `burn_rate` $= \text{consumed\_fraction}$ across the evaluated window (`> 1.0` indicates budget exhaustion within the window; `<= 1.0` indicates within budget).

### Exclusions
- `excluded_severities` defaults to `["informational"]` so informational annotations do not consume `incident_free_time` error budgets unless explicitly configured.
- Concurrent incidents on the same service are interval-merged before summing downtime so overlapping signals never double-count outage minutes.

---

## 2. Incident Lifecycle Analytics (`MTTD`, `MTTA`, `MTTR`)

All durations are computed exclusively from structured PostgreSQL timestamps (`alert_events.source_timestamp`, `incidents.opened_at`, `incidents.acknowledged_at`, `incidents.resolved_at`, `incidents.closed_at`). Durations are **never** parsed or inferred from timeline summary display text.

| Metric | Formula | Authoritative Timestamp Sources | Exclusions / Edge Cases |
|---|---|---|---|
| **MTTD** (Mean Time to Detect) | $\frac{1}{N} \sum (\text{opened\_at} - \min(\text{alert.source\_timestamp}))$ | `incidents.opened_at` minus earliest linked `alert_events.source_timestamp` via `incident_alerts` | Manually opened incidents with no linked alerts or clock-skewed records (`source_timestamp > opened_at`) are excluded and counted in `excluded_count`. |
| **MTTA** (Mean Time to Acknowledge) | $\frac{1}{N} \sum (\text{acknowledged\_at} - \text{opened\_at})$ | `incidents.acknowledged_at` minus `incidents.opened_at` | Unacknowledged incidents (`acknowledged_at IS NULL`) and negative skews (`acknowledged_at < opened_at`) are excluded from mean and surfaced in counts. |
| **MTTR** (Mean Time to Resolve) | $\frac{1}{N} \sum (\text{COALESCE}(\text{resolved\_at}, \text{closed\_at}) - \text{opened\_at})$ | First of `incidents.resolved_at` / `closed_at` minus `incidents.opened_at` | Still-open incidents (`resolved_at IS NULL AND closed_at IS NULL`) and negative skews are excluded from mean and surfaced in counts. |
