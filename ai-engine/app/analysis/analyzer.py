from __future__ import annotations

from pydantic import ValidationError

from app.analysis.grounding import ground_hypotheses
from app.analysis.prompt_builder import PROMPT_VERSION, build_analysis_prompts
from app.guardrails import (
    detect_prompt_injection,
    redact_evidence_package,
    sanitize_evidence_package,
    sanitize_model_output,
)
from app.providers.base import InvalidModelOutputError, ModelProvider
from app.schemas.contracts import SCHEMA_VERSION, EvidencePackage, InvestigationReport


class InvestigationAnalyzer:
    """Orchestrates bounded prompt construction, provider invocation, and strict schema validation."""

    def __init__(self, provider: ModelProvider) -> None:
        self._provider = provider

    @property
    def provider(self) -> ModelProvider:
        return self._provider

    async def investigate(self, package: EvidencePackage) -> InvestigationReport:
        sanitized_pkg, guardrail_warnings = sanitize_evidence_package(package)
        redacted_pkg, did_redact = redact_evidence_package(sanitized_pkg)
        injection_hits = detect_prompt_injection(redacted_pkg)

        system_prompt, user_prompt = build_analysis_prompts(redacted_pkg)
        raw_result = await self._provider.generate_investigation(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            package=redacted_pkg,
        )

        payload = dict(raw_result.parsed_payload)
        payload.setdefault("schema_version", SCHEMA_VERSION)
        payload.setdefault("provider", raw_result.provider)
        payload.setdefault("model", raw_result.model)
        payload.setdefault("prompt_version", PROMPT_VERSION)

        try:
            report = InvestigationReport.model_validate(payload)
        except ValidationError as exc:
            raise InvalidModelOutputError(
                f"model output failed InvestigationReport validation: {exc}"
            ) from exc

        report = sanitize_model_output(report)
        report = ground_hypotheses(report, redacted_pkg)

        extra_notes: list[str] = [
            f"Untrusted input guardrail applied: {w}." for w in guardrail_warnings
        ]
        if did_redact:
            extra_notes.append(
                "Sensitive credentials or tokens were redacted from evidence before model submission."
            )
        if injection_hits:
            extra_notes.append(
                f"Potential prompt-injection pattern detected ({', '.join(injection_hits)}); treated strictly as inert data."
            )

        if extra_notes:
            combined = list(report.limitations)
            for note in extra_notes:
                if note not in combined and len(combined) < 10:
                    combined.append(note)
            report.limitations = combined

        return report
