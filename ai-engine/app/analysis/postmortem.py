from __future__ import annotations

from app.guardrails import (
    redact_evidence_package,
    redact_sensitive_text,
    sanitize_evidence_package,
    sanitize_model_output,
)
from app.schemas.contracts import (
    EvidencePackage,
    InvestigationReport,
    PostmortemDraft,
)


def generate_postmortem_draft(
    package: EvidencePackage,
    investigation_report: InvestigationReport | None = None,
) -> PostmortemDraft:
    """Build a human-reviewable postmortem draft separating facts, hypotheses, and action items."""
    sanitized_pkg, _ = sanitize_evidence_package(package)
    pkg, did_redact = redact_evidence_package(sanitized_pkg)

    service_label = (
        f"{pkg.service.name or pkg.service.slug} ({pkg.service.environment})"
        if pkg.service is not None
        else "unspecified service"
    )

    confirmed_facts: list[str] = [
        f"Incident #{pkg.incident_number} ('{pkg.title}') opened at {pkg.opened_at} with severity '{pkg.severity}' and status '{pkg.status}' on {service_label}.",
    ]
    for alert in pkg.alerts[:10]:
        confirmed_facts.append(
            f"Alert '{alert.title}' (status={alert.status}, severity={alert.severity}, source_timestamp={alert.source_timestamp})."
        )
    for dep in pkg.deployments[:5]:
        confirmed_facts.append(
            f"Recorded {dep.change_type} '{dep.version}' at {dep.deployed_at}."
        )
    if pkg.evidence_items:
        ids = ", ".join(item.evidence_id for item in pkg.evidence_items[:10])
        confirmed_facts.append(f"Attached telemetry evidence IDs: {ids}.")

    timeline_summary: list[str] = [
        f"{ev.created_at} [{ev.event_type}]: {ev.summary}"
        for ev in pkg.timeline_highlights[:20]
    ]
    if not timeline_summary:
        timeline_summary = [f"{pkg.opened_at} [incident_opened]: {pkg.title}"]

    hypotheses_and_uncertainty: list[str] = []
    action_items: list[str] = []
    missing_evidence: list[str] = []
    limitations: list[str] = [
        "Draft generated for human review; confirmed facts are separated from unconfirmed hypotheses.",
    ]
    if did_redact:
        limitations.append(
            "Sensitive credentials or tokens were redacted before generating this draft."
        )

    if investigation_report is not None:
        clean_rep = sanitize_model_output(investigation_report)
        for hyp in clean_rep.hypotheses:
            ev_refs = (
                ", ".join(hyp.supporting_evidence_ids)
                if hyp.supporting_evidence_ids
                else "none"
            )
            hypotheses_and_uncertainty.append(
                f"Hypothesis #{hyp.rank} [{hyp.evidence_status}, confidence={hyp.confidence_band}]: "
                f"{hyp.title} — {hyp.explanation} (supporting_evidence_ids: {ev_refs})"
            )
        hypotheses_and_uncertainty.append(
            f"Overall uncertainty ({clean_rep.confidence_band}): {clean_rep.uncertainty_explanation}"
        )
        for step in clean_rep.recommended_verification_steps[:5]:
            action_items.append(f"[Verify] {step}")
        for rem in clean_rep.human_remediation_suggestions[:5]:
            action_items.append(f"[Human Review] {rem}")
        missing_evidence.extend(clean_rep.missing_evidence[:10])
        for lim in clean_rep.limitations:
            if lim not in limitations and len(limitations) < 10:
                limitations.append(lim)
    else:
        hypotheses_and_uncertainty.append(
            "No AI investigation report was attached; root-cause hypotheses must be authored by responders."
        )
        action_items.extend(
            [
                "[Verify] Review Prometheus metrics, Loki logs, and Tempo traces around incident start.",
                "[Human Review] Assign owners and due dates to follow-up reliability actions.",
            ]
        )

    impact_summary = redact_sensitive_text(
        f"Incident #{pkg.incident_number} affected {service_label} with severity '{pkg.severity}' "
        f"and {len(pkg.alerts)} correlated alert(s)."
    )[0]

    md_lines = [
        f"# Postmortem Draft — Incident #{pkg.incident_number}: {pkg.title}",
        "",
        "> **Human Review Required:** This draft is advisory-only and separates confirmed facts from unconfirmed hypotheses.",
        "",
        "## Impact Summary",
        impact_summary,
        "",
        "## Confirmed Facts",
        *[f"- {fact}" for fact in confirmed_facts],
        "",
        "## Timeline",
        *[f"- {entry}" for entry in timeline_summary],
        "",
        "## Hypotheses & Uncertainty (Not Confirmed Root Cause)",
        *[f"- {hyp}" for hyp in hypotheses_and_uncertainty],
        "",
        "## Action Items (Human Review Required)",
        *[f"- [ ] {item}" for item in action_items],
        "",
        "## Limitations & Missing Evidence",
        *[f"- Limitation: {lim}" for lim in limitations],
        *[f"- Missing evidence: {m}" for m in missing_evidence],
    ]
    markdown_draft = "\n".join(md_lines)[:16000]

    return PostmortemDraft(
        incident_id=pkg.incident_id,
        incident_number=pkg.incident_number,
        title=pkg.title,
        impact_summary=impact_summary,
        confirmed_facts=confirmed_facts[:25],
        timeline_summary=timeline_summary[:25],
        hypotheses_and_uncertainty=hypotheses_and_uncertainty[:15],
        action_items=action_items[:15],
        missing_evidence=missing_evidence[:10],
        limitations=limitations[:10],
        markdown_draft=markdown_draft,
    )
