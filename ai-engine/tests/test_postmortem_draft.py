from fastapi.testclient import TestClient

from app.analysis import InvestigationAnalyzer, generate_postmortem_draft
from app.config import AISettings
from app.main import create_app
from app.providers import MockModelProvider
from app.schemas.contracts import EvidenceItemSummary, EvidencePackage, ServiceContext


async def test_postmortem_draft_separates_facts_hypotheses_and_action_items() -> None:
    pkg = EvidencePackage(
        organization_id="org-1",
        incident_id="inc-44",
        incident_number=44,
        title="Checkout errors Bearer pmsecret12345",
        severity="high",
        status="resolved",
        opened_at="2026-01-01T00:00:00Z",
        service=ServiceContext(
            service_id="svc-1",
            slug="checkout-api",
            name="Checkout API",
            environment="demo",
        ),
        evidence_items=[
            EvidenceItemSummary(
                evidence_id="ev-prom-44",
                source_type="prometheus",
                query_summary="http_5xx_rate",
                query_window_start="2026-01-01T00:00:00Z",
                query_window_end="2026-01-01T00:05:00Z",
                status="ok",
                payload={"rate": 0.15},
            )
        ],
    )
    report = await InvestigationAnalyzer(MockModelProvider()).investigate(pkg)
    draft = generate_postmortem_draft(pkg, report)

    assert draft.advisory_only is True
    assert draft.human_review_required is True
    assert "pmsecret12345" not in draft.markdown_draft
    assert any("ev-prom-44" in fact for fact in draft.confirmed_facts)
    assert any("Hypothesis #1" in hyp for hyp in draft.hypotheses_and_uncertainty)
    assert len(draft.action_items) >= 1
    assert "## Confirmed Facts" in draft.markdown_draft
    assert "## Hypotheses & Uncertainty" in draft.markdown_draft
    assert "## Action Items" in draft.markdown_draft


def test_postmortem_draft_endpoint_works_without_ai_report() -> None:
    settings = AISettings(
        env="test",
        host="127.0.0.1",
        port=8000,
        provider="mock",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="local-model",
        llm_api_key="",
        request_timeout_seconds=10.0,
        max_evidence_items=40,
        max_payload_bytes=262144,
    )
    client = TestClient(create_app(settings))
    resp = client.post(
        "/api/v1/postmortems/draft",
        json={
            "package": {
                "schema_version": "v1",
                "organization_id": "org-1",
                "incident_id": "inc-45",
                "incident_number": 45,
                "title": "Orders timeout",
                "severity": "medium",
                "status": "open",
                "opened_at": "2026-01-01T00:00:00Z",
            }
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["human_review_required"] is True
    assert len(body["confirmed_facts"]) >= 1
    assert len(body["hypotheses_and_uncertainty"]) >= 1
    assert len(body["action_items"]) >= 1
