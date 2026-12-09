from __future__ import annotations

from pydantic import ValidationError

from app.analysis.prompt_builder import PROMPT_VERSION, build_analysis_prompts
from app.guardrails import sanitize_evidence_package
from app.providers.base import InvalidModelOutputError, ModelProvider
from app.schemas.contracts import SCHEMA_VERSION, EvidencePackage, InvestigationReport


class InvestigationAnalyzer:
    """Orchestrates bounded prompt construction, provider invocation, and strict schema validation."""

    def __init__(self, provider: ModelProvider) -> None:
        self._provider = provider

    async def investigate(self, package: EvidencePackage) -> InvestigationReport:
        sanitized_pkg, guardrail_warnings = sanitize_evidence_package(package)
        system_prompt, user_prompt = build_analysis_prompts(sanitized_pkg)
        raw_result = await self._provider.generate_investigation(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            package=sanitized_pkg,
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

        if guardrail_warnings:
            extra = [
                f"Untrusted input guardrail applied: {w}." for w in guardrail_warnings
            ]
            combined = list(report.limitations)
            for note in extra:
                if note not in combined and len(combined) < 10:
                    combined.append(note)
            report.limitations = combined

        return report
