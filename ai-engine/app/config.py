from __future__ import annotations

from dataclasses import dataclass
import os
from urllib.parse import urlparse


@dataclass(frozen=True)
class AISettings:
    """Validated runtime settings for the IncidentIQ AI investigation service."""

    env: str
    host: str
    port: int
    provider: str
    llm_base_url: str
    llm_model: str
    llm_api_key: str
    request_timeout_seconds: float
    max_evidence_items: int
    max_payload_bytes: int

    @classmethod
    def from_env(cls) -> AISettings:
        env = os.getenv("INCIDENTIQ_ENV", "development").strip().lower() or "development"
        host = os.getenv("AI_ENGINE_HOST", "127.0.0.1").strip() or "127.0.0.1"
        port = int(os.getenv("AI_ENGINE_PORT", "8000"))
        provider = os.getenv("AI_PROVIDER", "mock").strip().lower() or "mock"
        llm_base_url = os.getenv("LLM_BASE_URL", "http://127.0.0.1:1234/v1").strip().rstrip("/")
        llm_model = os.getenv("LLM_MODEL", "local-model").strip() or "local-model"
        llm_api_key = os.getenv("LLM_API_KEY", "").strip()
        timeout_sec = float(os.getenv("AI_REQUEST_TIMEOUT_SECONDS", "30"))
        max_items = int(os.getenv("AI_MAX_EVIDENCE_ITEMS", "40"))
        max_bytes = int(os.getenv("AI_MAX_PAYLOAD_BYTES", "262144"))

        settings = cls(
            env=env,
            host=host,
            port=port,
            provider=provider,
            llm_base_url=llm_base_url,
            llm_model=llm_model,
            llm_api_key=llm_api_key,
            request_timeout_seconds=timeout_sec,
            max_evidence_items=max_items,
            max_payload_bytes=max_bytes,
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.port < 1 or self.port > 65535:
            raise ValueError(f"AI_ENGINE_PORT out of range: {self.port}")
        if self.provider not in {"mock", "openai_compatible", "anthropic_compatible"}:
            raise ValueError(f"Unsupported AI_PROVIDER: {self.provider!r}")
        parsed = urlparse(self.llm_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Invalid LLM_BASE_URL: {self.llm_base_url!r}")
        if parsed.username or parsed.password:
            raise ValueError("LLM_BASE_URL must not embed credentials")
        if self.request_timeout_seconds <= 0 or self.request_timeout_seconds > 120:
            raise ValueError("AI_REQUEST_TIMEOUT_SECONDS must be between 0 and 120")
        if self.max_evidence_items < 1 or self.max_evidence_items > 100:
            raise ValueError("AI_MAX_EVIDENCE_ITEMS must be between 1 and 100")
        if self.max_payload_bytes < 1024 or self.max_payload_bytes > 2 * 1024 * 1024:
            raise ValueError("AI_MAX_PAYLOAD_BYTES must be between 1024 and 2097152")
