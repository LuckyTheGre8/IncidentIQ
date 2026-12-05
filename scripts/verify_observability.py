#!/usr/bin/env python3
"""Static validation for IncidentIQ observability configs and Compose profiles."""

from __future__ import annotations

import pathlib
import re
import sys


REQUIRED_FILES = [
    "observability/otel-collector/otel-collector-config.yaml",
    "observability/prometheus/prometheus.yml",
    "observability/loki/loki-config.yaml",
    "observability/tempo/tempo-config.yaml",
    "docs/operations/observability-stack.md",
]

FORBIDDEN_LOKI_INDEX_LABELS = {
    "trace_id",
    "span_id",
    "request_id",
    "user_id",
    "pod_uid",
    "order_id",
    "deployment.id",
}


def main() -> int:
    root = pathlib.Path(".")
    missing = [f for f in REQUIRED_FILES if not (root / f).is_file()]
    if missing:
        print(f"ERROR: Missing observability files: {missing}", file=sys.stderr)
        return 1

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    if ":latest" in compose:
        print("ERROR: Floating :latest tag found in docker-compose.yml", file=sys.stderr)
        return 1
    for svc in ("otel-collector", "prometheus", "loki", "tempo"):
        if f"  {svc}:" not in compose:
            print(f"ERROR: Missing {svc} service in docker-compose.yml", file=sys.stderr)
            return 1
    for vol in ("incidentiq_prometheus_data", "incidentiq_loki_data", "incidentiq_tempo_data"):
        if vol not in compose:
            print(f"ERROR: Missing persistent volume {vol} in docker-compose.yml", file=sys.stderr)
            return 1

    otel = (root / "observability/otel-collector/otel-collector-config.yaml").read_text(encoding="utf-8")
    for required in ("memory_limiter", "sending_queue", "retry_on_failure", "otlphttp/prometheus", "otlphttp/loki", "otlp/tempo"):
        if required not in otel:
            print(f"ERROR: Missing {required} in otel-collector-config.yaml", file=sys.stderr)
            return 1

    loki = (root / "observability/loki/loki-config.yaml").read_text(encoding="utf-8")
    if "allow_structured_metadata: true" not in loki or "schema: v13" not in loki:
        print("ERROR: Loki config must enable structured metadata with schema v13", file=sys.stderr)
        return 1

    index_section = loki.split("default_resource_attributes_as_index_labels:")[1].split("limits_config:")[0]
    for bad in FORBIDDEN_LOKI_INDEX_LABELS:
        if re.search(rf"\b{re.escape(bad)}\b", index_section):
            print(f"ERROR: High-cardinality label {bad!r} must not be in Loki index labels", file=sys.stderr)
            return 1

    prom = (root / "observability/prometheus/prometheus.yml").read_text(encoding="utf-8")
    if "otlp:" not in prom or "otel-collector:8888" not in prom:
        print("ERROR: Prometheus config missing OTLP block or otel-collector scrape job", file=sys.stderr)
        return 1

    tempo = (root / "observability/tempo/tempo-config.yaml").read_text(encoding="utf-8")
    if "block_retention:" not in tempo or "otlp:" not in tempo:
        print("ERROR: Tempo config missing OTLP receiver or block_retention", file=sys.stderr)
        return 1

    print("Observability static validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
