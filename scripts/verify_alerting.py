#!/usr/bin/env python3
"""Static validation for IncidentIQ Prometheus alert rules, Alertmanager config, and samples."""

from __future__ import annotations

import json
import pathlib
import re
import sys


REQUIRED_FILES = [
    "observability/prometheus/rules/incidentiq-demo-alerts.yml",
    "observability/alertmanager/alertmanager.yml",
    "observability/alertmanager/webhook-token.example",
    "observability/alertmanager/samples/firing-high-error-rate.json",
    "observability/alertmanager/samples/resolved-high-error-rate.json",
    "docs/operations/alerting-pipeline.md",
]


def main() -> int:
    root = pathlib.Path(".")
    missing = [f for f in REQUIRED_FILES if not (root / f).is_file()]
    if missing:
        print(f"ERROR: Missing alerting files: {missing}", file=sys.stderr)
        return 1

    rules = (root / "observability/prometheus/rules/incidentiq-demo-alerts.yml").read_text(encoding="utf-8")
    for category in ("availability", "error_rate", "latency", "saturation"):
        if f"category: {category}" not in rules:
            print(f"ERROR: Missing alert rule category {category!r}", file=sys.stderr)
            return 1
    for required_field in ("alert:", "expr:", "for:", "severity:", "summary:", "description:"):
        if required_field not in rules:
            print(f"ERROR: Missing {required_field!r} in Prometheus rules", file=sys.stderr)
            return 1

    am = (root / "observability/alertmanager/alertmanager.yml").read_text(encoding="utf-8")
    for required in ("group_by:", "inhibit_rules:", "send_resolved: true", "credentials_file: /etc/alertmanager/secrets/webhook-token"):
        if required not in am:
            print(f"ERROR: Missing {required!r} in alertmanager.yml", file=sys.stderr)
            return 1
    if re.search(r"^\s*credentials:\s+", am, flags=re.MULTILINE):
        print("ERROR: Inline credentials found in alertmanager.yml; use credentials_file", file=sys.stderr)
        return 1

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    for token in ("  alertmanager:", "incidentiq_alertmanager_data", "./observability/prometheus/rules:/etc/prometheus/rules:ro", "./observability/alertmanager/secrets:/etc/alertmanager/secrets:ro"):
        if token not in compose:
            print(f"ERROR: Missing {token!r} in docker-compose.yml", file=sys.stderr)
            return 1

    for sample_name in ("firing-high-error-rate.json", "resolved-high-error-rate.json"):
        data = json.loads((root / "observability/alertmanager/samples" / sample_name).read_text(encoding="utf-8"))
        if data.get("version") != "4" or not data.get("alerts"):
            print(f"ERROR: Invalid sample payload {sample_name}", file=sys.stderr)
            return 1

    print("Alerting static validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
