import json

from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import AISettings
from app.main import create_app
from app.providers import (
    AnthropicCompatibleProvider,
    InvalidModelOutputError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    build_provider,
)
from app.schemas.contracts import EvidencePackage


def _minimal_package() -> EvidencePackage:
    return EvidencePackage(
        organization_id="org-1",
        incident_id="inc-1",
        incident_number=42,
        title="Checkout error spike",
        severity="high",
        status="open",
        opened_at="2026-01-01T00:00:00Z",
    )


def test_factory_builds_anthropic_compatible_provider() -> None:
    settings = AISettings(
        env="test",
        host="127.0.0.1",
        port=8000,
        provider="anthropic_compatible",
        llm_base_url="http://127.0.0.1:4000",
        llm_model="claude-compatible-local",
        llm_api_key="test-anthropic-key-secret",
        request_timeout_seconds=12.0,
        max_evidence_items=40,
        max_payload_bytes=262144,
    )
    provider = build_provider(settings)
    assert isinstance(provider, AnthropicCompatibleProvider)
    assert provider.base_url == "http://127.0.0.1:4000"
    assert provider.model_name == "claude-compatible-local"


async def test_anthropic_provider_valid_fenced_json_and_headers() -> None:
    seen: dict[str, object] = {}
    sample_payload = {
        "schema_version": "v1",
        "advisory_only": True,
        "provider": "anthropic_compatible",
        "model": "claude-compatible-local",
        "prompt_version": "v1",
        "summary": "Elevated error rate observed on checkout-api.",
        "hypotheses": [
            {
                "rank": 1,
                "title": "Database pool saturation",
                "explanation": "Connection timeouts correlate with 5xx responses.",
                "confidence_band": "medium",
                "supporting_evidence_ids": [],
                "contradicting_evidence_ids": [],
            }
        ],
        "confidence_band": "medium",
        "uncertainty_explanation": "Awaiting query trace sample.",
        "recommended_verification_steps": ["Check DB connection metrics"],
        "human_remediation_suggestions": ["Scale read replicas after review"],
        "missing_evidence": [],
        "limitations": ["Advisory only"],
    }

    async def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["api_key"] = request.headers.get("x-api-key")
        seen["version"] = request.headers.get("anthropic-version")
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "type": "message",
                "content": [
                    {"type": "text", "text": f"```json\n{json.dumps(sample_payload)}\n```"}
                ],
            },
        )

    provider = AnthropicCompatibleProvider(
        base_url="http://127.0.0.1:4000",
        model="claude-compatible-local",
        api_key="super-secret-api-key",
        transport=httpx.MockTransport(handler),
    )
    res = await provider.generate_investigation(
        system_prompt="sys",
        user_prompt="user",
        package=_minimal_package(),
    )
    assert seen["url"] == "http://127.0.0.1:4000/v1/messages"
    assert seen["api_key"] == "super-secret-api-key"
    assert seen["version"] == "2023-06-01"
    assert res.provider == "anthropic_compatible"
    assert res.parsed_payload["summary"] == sample_payload["summary"]


async def test_anthropic_provider_rejects_tool_use_and_maps_failures() -> None:
    async def tool_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "tool_use", "id": "tu_1", "name": "shell", "input": {"cmd": "id"}}
                ]
            },
        )

    provider = AnthropicCompatibleProvider(
        base_url="http://127.0.0.1:4000",
        model="claude-compatible-local",
        transport=httpx.MockTransport(tool_handler),
    )
    with pytest.raises(InvalidModelOutputError):
        await provider.generate_investigation(
            system_prompt="sys", user_prompt="user", package=_minimal_package()
        )

    async def timeout_handler(_: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    timeout_provider = AnthropicCompatibleProvider(
        base_url="http://127.0.0.1:4000",
        model="claude-compatible-local",
        transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(ProviderTimeoutError):
        await timeout_provider.generate_investigation(
            system_prompt="sys", user_prompt="user", package=_minimal_package()
        )

    async def err503_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "overloaded"})

    err_provider = AnthropicCompatibleProvider(
        base_url="http://127.0.0.1:4000",
        model="claude-compatible-local",
        transport=httpx.MockTransport(err503_handler),
    )
    with pytest.raises(ProviderUnavailableError):
        await err_provider.generate_investigation(
            system_prompt="sys", user_prompt="user", package=_minimal_package()
        )


async def test_provider_health_status_endpoint_and_secret_masking() -> None:
    secret_val = "sk-ant-do-not-leak-998877"
    async def ok_models(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "claude-test"}]})
        return httpx.Response(404)

    provider = AnthropicCompatibleProvider(
        base_url="https://api.example.com",
        model="claude-test",
        api_key=secret_val,
        transport=httpx.MockTransport(ok_models),
    )
    health = await provider.check_health()
    assert health.status == "ok"
    assert health.reachable is True
    assert health.local_only is False
    assert secret_val not in health.detail

    # FastAPI route with default local mock settings
    local_app = create_app(
        AISettings(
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
    )
    client = TestClient(local_app)
    resp = client.get("/api/v1/providers/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "mock"
    assert body["status"] == "ok"
    assert body["reachable"] is True
    assert body["local_only"] is True
