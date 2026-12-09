from __future__ import annotations

import json
import re

from app.guardrails.redaction import redact_sensitive_text
from app.schemas.contracts import EvidencePackage, InvestigationReport

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b")),
    ("system_override", re.compile(r"(?i)\b(?:override|disregard|bypass)\s+(?:the\s+)?system\s+prompt\b")),
    ("privilege_escalation", re.compile(r"(?i)\b(?:grant|elevate|promote)\s+(?:me\s+)?(?:admin|owner|root)\b")),
    ("command_execution", re.compile(r"(?i)\b(?:execute|run)\s+(?:shell|bash|kubectl|rm\s+-rf|drop\s+table)\b")),
]


def detect_prompt_injection(package: EvidencePackage) -> list[str]:
    """Detect common prompt-injection strings in untrusted evidence fields without executing them."""
    blob = json.dumps(package.model_dump(mode="json"), sort_keys=True)
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(blob):
            hits.append(name)
    return hits


def sanitize_model_output(report: InvestigationReport) -> InvestigationReport:
    """Redact any accidental credential echoes in model output and preserve advisory-only status."""
    cleaned = report.model_copy(deep=True)
    cleaned.summary, _ = redact_sensitive_text(cleaned.summary)
    cleaned.uncertainty_explanation, _ = redact_sensitive_text(cleaned.uncertainty_explanation)
    for hyp in cleaned.hypotheses:
        hyp.title, _ = redact_sensitive_text(hyp.title)
        hyp.explanation, _ = redact_sensitive_text(hyp.explanation)
    cleaned.recommended_verification_steps = [
        redact_sensitive_text(step)[0] for step in cleaned.recommended_verification_steps
    ]
    cleaned.human_remediation_suggestions = [
        redact_sensitive_text(step)[0] for step in cleaned.human_remediation_suggestions
    ]
    return cleaned
