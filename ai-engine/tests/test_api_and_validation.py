from fastapi.testclient import TestClient

from app.analysis import InvestigationAnalyzer
from app.config import AISettings
from app.main import create_app
from app.providers.base import (
    ModelProvider,
    ProviderTimeoutError,
    ProviderUnavailableError,
    RawModelResult,
)
from app.schemas.contracts import EvidencePackage


def _test_settings(max_payload_bytes: int = 262144) -> AISettings:
    return AISettings(
        env="test",
        host="127.0.0.1",
        port=8000,
        provider="mock",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="local-model",
        llm_api_key="",
        request_timeout_seconds=10.0,
        max_evidence_items=40,
        max_payload_bytes=max_payload_bytes,
    )


def _sample_payload() -> dict:
    return {
        "schema_version": "v1",
        "organization_id": "org-1",
        "incident_id": "inc-1",
        "incident_number": 5,
        "title": "API 5xx surge",
        "severity": "high",
        "status": "open",
        "opened_at": "2026-01-01T00:00:00Z",
        "evidence_items": [
            {
                "evidence_id": "ev-1",
                "source_type": "prometheus",
                "query_summary": "http_5xx",
                "query_window_start": "2026-01-01T00:00:00Z",
                "query_window_end": "2026-01-01T00:05:00Z",
                "status": "ok",
                "payload": {"rate": 0.4},
            }
        ],
    }


def test_investigate_endpoint_with_default_mock_provider() -> None:
    app = create_app(_test_settings())
    client = TestClient(app)
    resp = client.post("/api/v1/investigate", json=_sample_payload())
    assert resp.status_code == 200
    body = resp.json()
    assert body["advisory_only"] is True
    assert body["provider"] == "mock"
    assert body["hypotheses"][0]["supporting_evidence_ids"] == ["ev-1"]


def test_investigate_endpoint_maps_timeout_unavailable_and_schema_errors() -> None:
    class TimeoutProvider(ModelProvider):
        provider_name = "mock"
        model_name = "m"

        async def generate_investigation(self, *, system_prompt: str, user_prompt: str, package: EvidencePackage) -> RawModelResult:
            raise ProviderTimeoutError("timed out")

    class UnavailableProvider(ModelProvider):
        provider_name = "mock"
        model_name = "m"

        async def generate_investigation(self, *, system_prompt: str, user_prompt: str, package: EvidencePackage) -> RawModelResult:
            raise ProviderUnavailableError("down")

    class BadSchemaProvider(ModelProvider):
        provider_name = "mock"
        model_name = "m"

        async def generate_investigation(self, *, system_prompt: str, user_prompt: str, package: EvidencePackage) -> RawModelResult:
            return RawModelResult(
                provider="mock",
                model="m",
                raw_text="{}",
                parsed_payload={"advisory_only": False, "summary": "missing hypotheses"},
            )

    c_timeout = TestClient(create_app(_test_settings(), analyzer=InvestigationAnalyzer(TimeoutProvider())))
    assert c_timeout.post("/api/v1/investigate", json=_sample_payload()).status_code == 504

    c_unavail = TestClient(create_app(_test_settings(), analyzer=InvestigationAnalyzer(UnavailableProvider())))
    assert c_unavail.post("/api/v1/investigate", json=_sample_payload()).status_code == 503

    c_bad = TestClient(create_app(_test_settings(), analyzer=InvestigationAnalyzer(BadSchemaProvider())))
    assert c_bad.post("/api/v1/investigate", json=_sample_payload()).status_code == 502

    c_oversize = TestClient(create_app(_test_settings(max_payload_bytes=32)))
    assert c_oversize.post("/api/v1/investigate", json=_sample_payload()).status_code == 413
