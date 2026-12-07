import json

import httpx
import pytest

from app.config import AISettings
from app.providers import (
    InvalidModelOutputError,
    OpenAICompatibleProvider,
    ProviderTimeoutError,
    ProviderUnavailableError,
    build_provider,
)
from app.schemas.contracts import EvidencePackage


def _minimal_package() -> EvidencePackage:
    return EvidencePackage(
        organization_id="org-1",
        incident_id="inc-1",
        incident_number=7,
        title="Latency spike",
        severity="high",
        status="open",
        opened_at="2026-01-01T00:00:00Z",
    )


def test_factory_builds_configurable_openai_provider() -> None:
    settings = AISettings(
        env="test",
        host="127.0.0.1",
        port=8000,
        provider="openai_compatible",
        llm_base_url="http://localhost:1234/v1/",
        llm_model="qwen2.5-14b-instruct",
        llm_api_key="lm-studio",
        request_timeout_seconds=15.0,
        max_evidence_items=40,
        max_payload_bytes=262144,
    )
    provider = build_provider(settings)
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.base_url == "http://localhost:1234/v1"
    assert provider.model_name == "qwen2.5-14b-instruct"
    assert provider.timeout_seconds == 15.0


async def test_openai_provider_valid_and_fenced_json_and_custom_url_model() -> None:
    seen: dict[str, object] = {}
    sample_report = {
        "schema_version": "v1",
        "advisory_only": True,
        "provider": "openai_compatible",
        "model": "custom-local-model",
        "prompt_version": "v1",
        "summary": "Observed elevated latency.",
        "hypotheses": [
            {
                "rank": 1,
                "title": "DB pool exhaustion",
                "explanation": "Hypothesis explanation.",
                "confidence_band": "medium",
                "supporting_evidence_ids": [],
                "contradicting_evidence_ids": [],
            }
        ],
        "confidence_band": "medium",
        "uncertainty_explanation": "Limited telemetry.",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        body = json.loads(request.content.decode("utf-8"))
        seen["model"] = body["model"]
        content = f"```json\n{json.dumps(sample_report)}\n```"
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": content}}]},
        )

    provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:1234/v1",
        model="custom-local-model",
        api_key="test-key",
        transport=httpx.MockTransport(handler),
    )
    result = await provider.generate_investigation(
        system_prompt="sys",
        user_prompt="usr",
        package=_minimal_package(),
    )
    assert seen["url"] == "http://127.0.0.1:1234/v1/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["model"] == "custom-local-model"
    assert result.parsed_payload["summary"] == "Observed elevated latency."


async def test_openai_provider_maps_timeout_unavailable_and_malformed_output() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    timeout_provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:1234/v1",
        model="local",
        transport=httpx.MockTransport(timeout_handler),
    )
    with pytest.raises(ProviderTimeoutError):
        await timeout_provider.generate_investigation(
            system_prompt="sys", user_prompt="usr", package=_minimal_package()
        )

    def error_503_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    unavailable_provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:1234/v1",
        model="local",
        transport=httpx.MockTransport(error_503_handler),
    )
    with pytest.raises(ProviderUnavailableError):
        await unavailable_provider.generate_investigation(
            system_prompt="sys", user_prompt="usr", package=_minimal_package()
        )

    def bad_json_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not json at all"}}]},
        )

    bad_output_provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:1234/v1",
        model="local",
        transport=httpx.MockTransport(bad_json_handler),
    )
    with pytest.raises(InvalidModelOutputError):
        await bad_output_provider.generate_investigation(
            system_prompt="sys", user_prompt="usr", package=_minimal_package()
        )
