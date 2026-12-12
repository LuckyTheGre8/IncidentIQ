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


class AnthropicCompatibleProvider(ModelProvider):
    """Optional second provider adapter for Anthropic Messages-compatible APIs."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout_seconds: float = 30.0,
        anthropic_version: str = "2023-06-01",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_name = "anthropic_compatible"
        self.base_url = base_url.rstrip("/")
        self.model_name = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.anthropic_version = anthropic_version
        self._transport = transport

    def _endpoint(self, path: str) -> str:
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}{path}"
        return f"{self.base_url}/v1{path}"

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "anthropic-version": self.anthropic_version,
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        return headers

    async def generate_investigation(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        package: EvidencePackage,
    ) -> RawModelResult:
        _ = package
        request_body: dict[str, Any] = {
            "model": self.model_name,
            "max_tokens": 2048,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout_seconds),
                transport=self._transport,
            ) as client:
                response = await client.post(
                    self._endpoint("/messages"),
                    headers=self._headers(),
                    json=request_body,
                )
        except httpx.TimeoutException as exc:
            raise ProviderTimeoutError(
                f"anthropic_compatible provider timed out after {self.timeout_seconds}s"
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(
                f"anthropic_compatible provider connection failed: {exc}"
            ) from exc

        if response.status_code >= 500 or response.status_code == 429:
            raise ProviderUnavailableError(
                f"anthropic_compatible provider returned HTTP {response.status_code}"
            )
        if response.status_code >= 400:
            raise ProviderUnavailableError(
                f"anthropic_compatible provider rejected request with HTTP {response.status_code}"
            )

        try:
            envelope = response.json()
        except ValueError as exc:
            raise InvalidModelOutputError("provider response was not valid JSON") from exc

        if not isinstance(envelope, dict):
            raise InvalidModelOutputError("provider response JSON must be an object")

        content_blocks = envelope.get("content")
        if not isinstance(content_blocks, list) or not content_blocks:
            raise InvalidModelOutputError("provider response missing non-empty content blocks")

        text_parts: list[str] = []
        for block in content_blocks:
            if not isinstance(block, dict):
                raise InvalidModelOutputError("provider content block must be an object")
            block_type = str(block.get("type", "")).strip().lower()
            if block_type == "tool_use":
                raise InvalidModelOutputError(
                    "provider attempted tool_use; arbitrary tool execution is forbidden"
                )
            if block_type == "text":
                text = block.get("text")
                if isinstance(text, str) and text.strip():
                    text_parts.append(text)

        if not text_parts:
            raise InvalidModelOutputError("provider content blocks did not contain text JSON")

        cleaned = _strip_json_fences("\n".join(text_parts))
        try:
            parsed = json.loads(cleaned)
        except ValueError as exc:
            raise InvalidModelOutputError("provider message content was not valid JSON") from exc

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
        if not self.api_key and not local:
            return ProviderHealthStatus(
                provider=self.provider_name,
                model=self.model_name,
                status="misconfigured",
                reachable=False,
                local_only=local,
                detail="LLM_API_KEY is missing for non-local anthropic_compatible endpoint",
            )
        probe_timeout = min(self.timeout_seconds, 5.0)
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(probe_timeout),
                transport=self._transport,
            ) as client:
                response = await client.get(self._endpoint("/models"), headers=self._headers())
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
