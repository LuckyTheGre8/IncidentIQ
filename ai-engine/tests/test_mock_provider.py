from app.config import AISettings
from app.providers import MockModelProvider, build_provider
from app.schemas.contracts import (
    AlertSummary,
    DeploymentSummary,
    EvidenceItemSummary,
    EvidencePackage,
    InvestigationReport,
    ServiceContext,
)


def _sample_package() -> EvidencePackage:
    return EvidencePackage(
        organization_id="org-1",
        incident_id="inc-1",
        incident_number=42,
        title="High error rate on checkout-api",
        severity="high",
        status="open",
        opened_at="2026-01-01T00:00:00Z",
        service=ServiceContext(service_id="svc-1", slug="checkout-api", name="Checkout API"),
        alerts=[
            AlertSummary(
                alert_event_id="ae-1",
                fingerprint="fp-1",
                status="firing",
                severity="high",
                title="CheckoutHighErrorRate",
                source_timestamp="2026-01-01T00:00:00Z",
            )
        ],
        deployments=[
            DeploymentSummary(
                deployment_id="dep-1",
                change_type="deploy",
                version="v1.4.2",
                deployed_at="2026-01-01T00:00:00Z",
            )
        ],
        evidence_items=[
            EvidenceItemSummary(
                evidence_id="ev-prom-1",
                source_type="prometheus",
                query_summary="http_5xx_rate",
                query_window_start="2026-01-01T00:00:00Z",
                query_window_end="2026-01-01T00:05:00Z",
                status="ok",
                payload={"value": 0.12},
            ),
            EvidenceItemSummary(
                evidence_id="ev-loki-1",
                source_type="loki",
                query_summary="error logs",
                query_window_start="2026-01-01T00:00:00Z",
                query_window_end="2026-01-01T00:05:00Z",
                status="unavailable",
            ),
        ],
    )


async def test_mock_provider_is_deterministic_and_cites_real_evidence_ids() -> None:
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
    provider = build_provider(settings)
    assert isinstance(provider, MockModelProvider)

    pkg = _sample_package()
    res1 = await provider.generate_investigation(system_prompt="sys", user_prompt="usr", package=pkg)
    res2 = await provider.generate_investigation(system_prompt="sys", user_prompt="usr", package=pkg)
    assert res1.raw_text == res2.raw_text

    report = InvestigationReport.model_validate(res1.parsed_payload)
    assert report.advisory_only is True
    assert report.provider == "mock"
    assert report.hypotheses[0].supporting_evidence_ids == ["ev-prom-1"]
    assert any("tempo" in item.lower() for item in report.missing_evidence)
    assert any("unavailable" in item.lower() for item in report.missing_evidence)
