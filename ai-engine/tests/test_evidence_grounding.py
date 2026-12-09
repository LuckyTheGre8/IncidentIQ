from app.analysis import InvestigationAnalyzer, ground_hypotheses
from app.providers.base import ModelProvider, RawModelResult
from app.schemas.contracts import (
    EvidenceItemSummary,
    EvidencePackage,
    Hypothesis,
    InvestigationReport,
)


def _pkg_with_one_item() -> EvidencePackage:
    return EvidencePackage(
        organization_id="org-1",
        incident_id="inc-1",
        incident_number=31,
        title="Checkout 5xx",
        severity="high",
        status="open",
        opened_at="2026-01-01T00:00:00Z",
        evidence_items=[
            EvidenceItemSummary(
                evidence_id="ev-prom-31",
                source_type="prometheus",
                query_summary="http_5xx",
                query_window_start="2026-01-01T00:00:00Z",
                query_window_end="2026-01-01T00:05:00Z",
                status="ok",
                payload={"rate": 0.2},
            ),
            EvidenceItemSummary(
                evidence_id="ev-tempo-31",
                source_type="tempo",
                query_summary="trace search",
                query_window_start="2026-01-01T00:00:00Z",
                query_window_end="2026-01-01T00:05:00Z",
                status="unavailable",
            ),
        ],
    )


def test_ground_hypotheses_strips_hallucinated_ids_and_marks_unsupported() -> None:
    pkg = _pkg_with_one_item()
    raw_report = InvestigationReport(
        provider="mock",
        model="m",
        prompt_version="v1",
        summary="Analysis",
        hypotheses=[
            Hypothesis(
                rank=1,
                title="Grounded hypothesis",
                explanation="Supported by real metric.",
                confidence_band="high",
                supporting_evidence_ids=["ev-prom-31", "ev-fake-999"],
                contradicting_evidence_ids=["ev-tempo-31"],
            ),
            Hypothesis(
                rank=2,
                title="Unverified hypothesis",
                explanation="Relies only on fabricated ID.",
                confidence_band="high",
                supporting_evidence_ids=["ev-nonexistent"],
                contradicting_evidence_ids=[],
            ),
        ],
        confidence_band="high",
        uncertainty_explanation="Some telemetry unavailable.",
    )

    grounded = ground_hypotheses(raw_report, pkg)
    assert grounded.hypotheses[0].supporting_evidence_ids == ["ev-prom-31"]
    assert grounded.hypotheses[0].contradicting_evidence_ids == ["ev-tempo-31"]
    assert grounded.hypotheses[0].evidence_status == "grounded"

    assert grounded.hypotheses[1].supporting_evidence_ids == []
    assert grounded.hypotheses[1].evidence_status == "unsupported"
    assert grounded.hypotheses[1].confidence_band == "low"
    assert "[Unsupported:" in grounded.hypotheses[1].explanation

    assert grounded.confidence_band == "medium"
    assert any("unverified evidence" in note.lower() for note in grounded.limitations)


async def test_analyzer_downgrades_confidence_when_all_hypotheses_unsupported() -> None:
    class UnsupportedProvider(ModelProvider):
        provider_name = "mock"
        model_name = "m"

        async def generate_investigation(self, *, system_prompt: str, user_prompt: str, package: EvidencePackage) -> RawModelResult:
            return RawModelResult(
                provider="mock",
                model="m",
                raw_text="{}",
                parsed_payload={
                    "schema_version": "v1",
                    "advisory_only": True,
                    "provider": "mock",
                    "model": "m",
                    "prompt_version": "v1",
                    "summary": "Speculative summary",
                    "hypotheses": [
                        {
                            "rank": 1,
                            "title": "Guess",
                            "explanation": "No evidence attached.",
                            "confidence_band": "high",
                            "supporting_evidence_ids": ["ev-missing"],
                            "contradicting_evidence_ids": [],
                        }
                    ],
                    "confidence_band": "high",
                    "uncertainty_explanation": "No evidence.",
                },
            )

    pkg = EvidencePackage(
        organization_id="org-1",
        incident_id="inc-1",
        incident_number=32,
        title="Test",
        severity="low",
        status="open",
        opened_at="2026-01-01T00:00:00Z",
    )
    report = await InvestigationAnalyzer(UnsupportedProvider()).investigate(pkg)
    assert report.hypotheses[0].evidence_status == "unsupported"
    assert report.confidence_band == "low"
