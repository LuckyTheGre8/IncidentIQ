from __future__ import annotations

from app.schemas.contracts import EvidencePackage, InvestigationReport


def ground_hypotheses(
    report: InvestigationReport, package: EvidencePackage
) -> InvestigationReport:
    """Verify every hypothesis links to real evidence IDs or is explicitly marked unsupported."""
    grounded = report.model_copy(deep=True)
    valid_ids = {item.evidence_id for item in package.evidence_items}
    unavailable_ids = [
        item.evidence_id
        for item in package.evidence_items
        if item.status == "unavailable"
    ]

    stripped_unverified = False
    unsupported_count = 0

    for hyp in grounded.hypotheses:
        filtered_support = [eid for eid in hyp.supporting_evidence_ids if eid in valid_ids]
        filtered_contra = [
            eid for eid in hyp.contradicting_evidence_ids if eid in valid_ids
        ]
        if len(filtered_support) != len(hyp.supporting_evidence_ids) or len(
            filtered_contra
        ) != len(hyp.contradicting_evidence_ids):
            stripped_unverified = True

        hyp.supporting_evidence_ids = filtered_support
        hyp.contradicting_evidence_ids = filtered_contra

        if not hyp.supporting_evidence_ids:
            hyp.evidence_status = "unsupported"
            hyp.confidence_band = "low"
            unsupported_count += 1
            marker = "[Unsupported: no verified evidence_ids linked]"
            if marker not in hyp.explanation:
                hyp.explanation = f"{hyp.explanation.rstrip()} {marker}"[:2000]
        else:
            hyp.evidence_status = "grounded"

    limitations = list(grounded.limitations)
    if stripped_unverified:
        note = "Removed unverified evidence ID(s) not present in the submitted evidence package."
        if note not in limitations and len(limitations) < 10:
            limitations.append(note)

    if unsupported_count > 0:
        note = f"{unsupported_count} hypothesis(es) had no verified supporting evidence IDs and were marked unsupported."
        if note not in limitations and len(limitations) < 10:
            limitations.append(note)

    if (unavailable_ids or grounded.missing_evidence) and grounded.confidence_band == "high":
        grounded.confidence_band = "medium"
        note = "Overall confidence capped at medium because some telemetry evidence was missing or unavailable."
        if note not in limitations and len(limitations) < 10:
            limitations.append(note)

    if unsupported_count == len(grounded.hypotheses):
        grounded.confidence_band = "low"

    grounded.limitations = limitations
    return grounded
