from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from app.config import AISettings
from app.main import create_app


def _sample_package() -> dict:
    return {
        "schema_version": "v1",
        "organization_id": "11111111-1111-1111-1111-111111111111",
        "incident_id": "22222222-2222-2222-2222-222222222222",
        "incident_number": 7,
        "title": "High 5xx error rate on checkout-api",
        "description": "Error ratio exceeded 5%.",
        "severity": "critical",
        "status": "open",
        "opened_at": "2026-12-08T00:00:00Z",
        "evidence_items": [
            {
                "evidence_id": "prom:abc123",
                "source_type": "prometheus",
                "query_summary": "error_rate",
                "query_window_start": "2026-12-07T23:30:00Z",
                "query_window_end": "2026-12-08T00:05:00Z",
                "status": "ok",
                "truncated": False,
                "payload": {"latest": 0.14},
            }
        ],
    }


def test_settings_validation_rejects_bad_urls_and_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_PROVIDER", "unsupported")
    with pytest.raises(ValueError, match="Unsupported AI_PROVIDER"):
        AISettings.from_env()

    monkeypatch.setenv("AI_PROVIDER", "mock")
    monkeypatch.setenv("LLM_BASE_URL", "http://user:pass@localhost:1234/v1")
    with pytest.raises(ValueError, match="credentials"):
        AISettings.from_env()


def test_health_ready_and_contract_validation() -> None:
    settings = AISettings(
        env="test",
        host="127.0.0.1",
        port=8000,
        provider="mock",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="local-model",
        llm_api_key="",
        request_timeout_seconds=15.0,
        max_evidence_items=40,
        max_payload_bytes=2048,
    )
    client = TestClient(create_app(settings=settings))

    assert client.get("/health").json()["status"] == "alive"
    ready = client.get("/ready").json()
    assert ready["status"] == "ready"
    assert ready["provider"] == "mock"

    ok_resp = client.post("/api/v1/investigate", json=_sample_package())
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["advisory_only"] is True
    assert body["schema_version"] == "v1"

    # Invalid extra field rejected strictly.
    bad_pkg = _sample_package()
    bad_pkg["unexpected_field"] = "injected"
    assert client.post("/api/v1/investigate", json=bad_pkg).status_code == 422

    # Oversized payload rejected with 413.
    big_pkg = _sample_package()
    big_pkg["description"] = "x" * 3000
    assert client.post("/api/v1/investigate", json=big_pkg).status_code == 413
