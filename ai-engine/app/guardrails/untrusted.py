from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from app.schemas.contracts import EvidencePackage

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DELIMITER_TAG_RE = re.compile(
    r"<\s*/?\s*(?:EVIDENCE_DATA|UNTRUSTED_EVIDENCE|SYSTEM|ASSISTANT|USER)\s*>",
    re.IGNORECASE,
)


def validate_safe_runbook_url(raw_url: str) -> tuple[str, bool]:
    """Allow only http/https runbook URLs; block javascript:, data:, file:, or malformed schemes."""
    cleaned = _CONTROL_CHAR_RE.sub("", raw_url).strip()
    if not cleaned:
        return "", False
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return "[BLOCKED_UNSAFE_URL]", True
    return cleaned[:512], False


def sanitize_untrusted_text(text: str, max_len: int = 4000) -> tuple[str, bool]:
    """Strip control characters and neutralize XML/prompt-delimiter breakout tags."""
    if not text:
        return "", False
    had_escape = False
    cleaned = _CONTROL_CHAR_RE.sub("", text)
    if _DELIMITER_TAG_RE.search(cleaned):
        had_escape = True
        cleaned = _DELIMITER_TAG_RE.sub("[TAG_NEUTRALIZED]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned, had_escape


def _sanitize_any(val: Any, warnings: list[str]) -> Any:
    if isinstance(val, str):
        cleaned, escaped = sanitize_untrusted_text(val, max_len=4000)
        if escaped and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")
        return cleaned
    if isinstance(val, dict):
        return {str(k)[:128]: _sanitize_any(v, warnings) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_any(item, warnings) for item in val]
    return val


def sanitize_evidence_package(package: EvidencePackage) -> tuple[EvidencePackage, list[str]]:
    """Return a deep-sanitized copy of EvidencePackage treating all fields as untrusted data."""
    warnings: list[str] = []
    pkg = package.model_copy(deep=True)

    pkg.title, esc = sanitize_untrusted_text(pkg.title, 300)
    if esc:
        warnings.append("delimiter_tag_neutralized")
    pkg.description, esc = sanitize_untrusted_text(pkg.description, 4000)
    if esc and "delimiter_tag_neutralized" not in warnings:
        warnings.append("delimiter_tag_neutralized")

    if pkg.service is not None:
        pkg.service.name, _ = sanitize_untrusted_text(pkg.service.name, 256)
        pkg.service.owner_team, _ = sanitize_untrusted_text(pkg.service.owner_team, 128)
        safe_url, blocked = validate_safe_runbook_url(pkg.service.runbook_url)
        pkg.service.runbook_url = safe_url
        if blocked:
            warnings.append("unsafe_runbook_url_blocked")

    for alert in pkg.alerts:
        alert.title, esc = sanitize_untrusted_text(alert.title, 300)
        if esc and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")
        alert.labels = {
            sanitize_untrusted_text(k, 128)[0]: sanitize_untrusted_text(v, 512)[0]
            for k, v in alert.labels.items()
        }

    for corr in pkg.correlations:
        corr.reason, esc = sanitize_untrusted_text(corr.reason, 1000)
        if esc and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")

    for dep in pkg.deployments:
        dep.summary, esc = sanitize_untrusted_text(dep.summary, 512)
        if esc and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")

    for item in pkg.evidence_items:
        item.query_summary, esc = sanitize_untrusted_text(item.query_summary, 1000)
        if esc and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")
        safe_ref, _ = validate_safe_runbook_url(item.source_ref)
        if item.source_ref and safe_ref == "[BLOCKED_UNSAFE_URL]":
            item.source_ref = safe_ref
            if "unsafe_source_ref_blocked" not in warnings:
                warnings.append("unsafe_source_ref_blocked")
        item.payload = _sanitize_any(item.payload, warnings)

    for ev in pkg.timeline_highlights:
        ev.summary, esc = sanitize_untrusted_text(ev.summary, 1000)
        if esc and "delimiter_tag_neutralized" not in warnings:
            warnings.append("delimiter_tag_neutralized")

    return pkg, warnings
