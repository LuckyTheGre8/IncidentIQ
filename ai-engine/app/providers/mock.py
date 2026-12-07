from __future__ import annotations

import json
from typing import Any

from app.providers.base import ModelProvider, RawModelResult
from app.schemas.contracts import SCHEMA_VERSION, EvidencePackage


class MockModelProvider(ModelProvider):
    """Deterministic model provider for offline development and automated tests."""

    def __init__(self, model_name: str = "mock-deterministic-v1") -> None:
        self.provider_name = "mock"
        self.model_name = model_name

    async def generate_investigation(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        package: EvidencePackage,
    ) -> RawModelResult:
        _ = (system_prompt, user_prompt)

        ok_evidence_ids = [
            item.evidence_id
            for item in package.evidence_items
            if item.status in ("ok", "partial")
        ][:10]
        unavailable_sources = [
            f"{item.source_type} evidence {item.evidence_id} was {item.status}"
            for item in package.evidence_items
            if item.status == "unavailable"
        ]
        present_sources = {item.source_type for item in package.evidence_items}
        missing_evidence = [
            f"No {source} evidence items were attached to this package."
            for source in ("prometheus", "loki", "tempo")
            if source not in present_sources
        ] + unavailable_sources

        service_label = (
            package.service.name or package.service.slug
            if package.service is not None
            else "the affected service"
        )
        alert_count = len(package.alerts)
        supporting_ids = ok_evidence_ids[:5]

        hypotheses: list[dict[str, Any]] = []
        if package.deployments:
            latest_dep = package.deployments[0]
            hypotheses.append(
                {
                    "rank": 1,
                    "title": f"Recent {latest_dep.change_type} ({latest_dep.version}) may have degraded {service_label}",
                    "explanation": (
                        f"Deployment {latest_dep.version} ({latest_dep.change_type}) occurred near the incident window "
                        f"while {alert_count} alert(s) fired for '{package.title}'. Temporal proximity is not causal proof "
                        "and requires verification against telemetry."
                    ),
                    "confidence_band": "medium" if supporting_ids else "low",
                    "supporting_evidence_ids": supporting_ids,
                    "contradicting_evidence_ids": [],
                }
            )
        else:
            hypotheses.append(
                {
                    "rank": 1,
                    "title": f"Service degradation or dependency saturation on {service_label}",
                    "explanation": (
                        f"Incident #{package.incident_number} ('{package.title}') has {alert_count} correlated alert(s) "
                        f"with severity '{package.severity}'. Attached telemetry should be inspected to isolate error "
                        "rate, latency, or resource saturation."
                    ),
                    "confidence_band": "medium" if supporting_ids else "low",
                    "supporting_evidence_ids": supporting_ids,
                    "contradicting_evidence_ids": [],
                }
            )

        hypotheses.append(
            {
                "rank": 2,
                "title": "Upstream traffic spike or downstream dependency latency",
                "explanation": (
                    f"Even without a recent deployment change, {service_label} can exhibit similar symptoms from "
                    "upstream request bursts, connection pool exhaustion, or downstream timeouts."
                ),
                "confidence_band": "low",
                "supporting_evidence_ids": supporting_ids[:2],
                "contradicting_evidence_ids": [],
            }
        )

        confidence_band = "medium" if supporting_ids and alert_count > 0 else "low"
        uncertainty_explanation = (
            "Mock deterministic provider synthesized hypotheses from bounded incident metadata and attached evidence IDs. "
            "No causal proof is established; human verification is required."
        )
        if not supporting_ids:
            uncertainty_explanation += " No healthy telemetry evidence items were available in the package."

        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "advisory_only": True,
            "provider": self.provider_name,
            "model": self.model_name,
            "prompt_version": "v1",
            "summary": (
                f"Advisory triage for incident #{package.incident_number} ({package.title}) affecting {service_label}: "
                f"{alert_count} alert(s), {len(package.deployments)} deployment marker(s), and "
                f"{len(package.evidence_items)} evidence item(s) reviewed."
            ),
            "hypotheses": hypotheses,
            "confidence_band": confidence_band,
            "uncertainty_explanation": uncertainty_explanation,
            "recommended_verification_steps": [
                "Inspect attached Prometheus metrics around incident start for error-rate and latency inflection.",
                "Review redacted Loki log excerpts for recurring error signatures or saturation warnings.",
                "Check Tempo trace durations and failing spans if trace evidence is attached.",
            ],
            "human_remediation_suggestions": [
                "Advisory suggestion: compare current behavior against the most recent deployment and prepare a human-approved rollback if regression is confirmed.",
                "Advisory suggestion: verify downstream dependencies and resource limits before applying configuration changes.",
            ],
            "missing_evidence": missing_evidence[:10],
            "limitations": [
                "Advisory-only output generated by deterministic mock provider.",
                "Temporal correlation and alert grouping do not establish root-cause proof.",
            ],
        }

        return RawModelResult(
            provider=self.provider_name,
            model=self.model_name,
            raw_text=json.dumps(payload),
            parsed_payload=payload,
        )
