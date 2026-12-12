from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.providers.base import (
    InvalidModelOutputError,
    ModelProvider,
    ProviderHealthStatus,
    ProviderTimeoutError,
    ProviderUnavailableError,
    RawModelResult,
    is_local_url,
)
from app.schemas.contracts import EvidencePackage

_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)


def _strip_json_fences(text: str) -> str:
    stripped = text.strip()
    match = _JSON_FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


class OpenAICompatibleProvider(ModelProvider):
    """Configurable OpenAI-compatible HTTP chat completions provider (LM Studio / local LLM)."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_name = "openai_compatible"
        self.base_url = base_url.rstrip("/")
        self.model_name = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    async def generate_investigation(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        package: EvidencePackage,
    ) -> RawModelResult:
        _ = package
        endpoint = f"{self.base_url}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        request_body: dict[str, Any] = {
            "model": self.model_name,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout_seconds),
                transport=self._transport,
            ) as client:
                response = await client.post(endpoint, headers=headers, json=request_body)
        except httpx.TimeoutException as exc:
            raise ProviderTimeoutError(
                f"openai_compatible provider timed out after {self.timeout_seconds}s"
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(
                f"openai_compatible provider connection failed: {exc}"
            ) from exc

        if response.status_code >= 500 or response.status_code == 429:
            raise ProviderUnavailableError(
                f"openai_compatible provider returned HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise ProviderUnavailableError(
                f"openai_compatible provider rejected request with HTTP {response.status_code}"
            )

        try:
            envelope = response.json()
        except ValueError as exc:
            raise InvalidModelOutputError("provider response was not valid JSON") from exc

        if not isinstance(envelope, dict):
            raise InvalidModelOutputError("provider response JSON must be an object")

        choices = envelope.get("choices")
        if not isinstance(choices, list) or not choices:
            raise InvalidModelOutputError("provider response missing non-empty choices")

        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            raise InvalidModelOutputError("provider choice entry must be an object")

        message = first_choice.get("message")
        if not isinstance(message, dict):
            raise InvalidModelOutputError("provider choice missing message object")

        if message.get("tool_calls"):
            raise InvalidModelOutputError(
                "provider attempted tool_calls; arbitrary tool execution is forbidden"
            )

        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise InvalidModelOutputError("provider message content is empty")

        cleaned = _strip_json_fences(content)
        try:
            parsed = json.loads(cleaned)
        except ValueError as exc:
            raise InvalidModelOutputError(
                "provider message content was not valid JSON"
            ) from exc

        if not isinstance(parsed, dict):
            raise InvalidModelOutputError("provider message JSON must be an object")

        return RawModelResult(
            provider=self.provider_name,
            model=self.model_name,
            raw_text=cleaned,
            parsed_payload=parsed,
        )

    async def check_health(self) -> ProviderHealthStatus:
        local = is_local_url(self.base_url)
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        probe_timeout = min(self.timeout_seconds, 5.0)
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(probe_timeout),
                transport=self._transport,
            ) as client:
                response = await client.get(f"{self.base_url}/models", headers=headers)
        except httpx.TimeoutException:
            return ProviderHealthStatus(
                provider=self.provider_name,
                model=self.model_name,
                status="unavailable",
                reachable=False,
                local_only=local,
                detail="provider health probe timed out",
            )
        except httpx.HTTPError:
            return ProviderHealthStatus(
                provider=self.provider_name,
                model=self.model_name,
                status="unavailable",
                reachable=False,
                local_only=local,
                detail="provider endpoint connection failed",
            )

        if 200 <= response.status_code < 300:
            return ProviderHealthStatus(
                provider=self.provider_name,
                model=self.model_name,
                status="ok",
                reachable=True,
                local_only=local,
                detail=f"provider responded HTTP {response.status_code}",
            )
        return ProviderHealthStatus(
            provider=self.provider_name,
            model=self.model_name,
            status="degraded",
            reachable=response.status_code < 500,
            local_only=local,
            detail=f"provider health probe returned HTTP {response.status_code}",
        )
