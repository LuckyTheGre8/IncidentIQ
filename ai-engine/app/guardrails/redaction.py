from __future__ import annotations

import re
from typing import Any

from app.schemas.contracts import EvidencePackage

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
    "dsn",
)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-|test-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(postgres(?:ql)?://[^:\s/]+:)([^@\s]+)(@)"), r"\1[REDACTED]\3"),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api_key|apikey)\s*[:=]\s*([^\s,;\"']+)"),
        r"\1=[REDACTED]",
    ),
]


def is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_sensitive_text(text: str) -> tuple[str, bool]:
    """Mask known credential, token, JWT, and connection-string patterns in text."""
    if not text:
        return "", False
    out = text
    changed = False
    for pattern, repl in _SECRET_PATTERNS:
        new_out, count = pattern.subn(repl, out)
        if count > 0:
            changed = True
            out = new_out
    return out, changed


def _redact_any(val: Any, state: list[bool]) -> Any:
    if isinstance(val, str):
        redacted, changed = redact_sensitive_text(val)
        if changed:
            state[0] = True
        return redacted
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            key_str = str(k)
            if is_sensitive_key(key_str):
                state[0] = True
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = _redact_any(v, state)
        return out
    if isinstance(val, list):
        return [_redact_any(item, state) for item in val]
    return val


def redact_evidence_package(package: EvidencePackage) -> tuple[EvidencePackage, bool]:
    """Apply defense-in-depth secret redaction across an EvidencePackage."""
    pkg = package.model_copy(deep=True)
    state = [False]

    pkg.title, c = redact_sensitive_text(pkg.title)
    state[0] = state[0] or c
    pkg.description, c = redact_sensitive_text(pkg.description)
    state[0] = state[0] or c

    if pkg.service is not None:
        pkg.service.name, c = redact_sensitive_text(pkg.service.name)
        state[0] = state[0] or c
        pkg.service.owner_team, c = redact_sensitive_text(pkg.service.owner_team)
        state[0] = state[0] or c
        pkg.service.runbook_url, c = redact_sensitive_text(pkg.service.runbook_url)
        state[0] = state[0] or c

    for alert in pkg.alerts:
        alert.title, c = redact_sensitive_text(alert.title)
        state[0] = state[0] or c
        alert.labels = _redact_any(alert.labels, state)

    for corr in pkg.correlations:
        corr.reason, c = redact_sensitive_text(corr.reason)
        state[0] = state[0] or c

    for dep in pkg.deployments:
        dep.summary, c = redact_sensitive_text(dep.summary)
        state[0] = state[0] or c

    for item in pkg.evidence_items:
        item.query_summary, c = redact_sensitive_text(item.query_summary)
        state[0] = state[0] or c
        item.source_ref, c = redact_sensitive_text(item.source_ref)
        state[0] = state[0] or c
        item.payload = _redact_any(item.payload, state)

    for ev in pkg.timeline_highlights:
        ev.summary, c = redact_sensitive_text(ev.summary)
        state[0] = state[0] or c

    return pkg, state[0]
