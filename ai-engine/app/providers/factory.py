from __future__ import annotations

from app.config import AISettings
from app.providers.anthropic_compatible import AnthropicCompatibleProvider
from app.providers.base import ModelProvider
from app.providers.mock import MockModelProvider
from app.providers.openai_compatible import OpenAICompatibleProvider


def build_provider(settings: AISettings) -> ModelProvider:
    """Instantiate the configured ModelProvider."""
    if settings.provider == "mock":
        return MockModelProvider()
    if settings.provider == "openai_compatible":
        return OpenAICompatibleProvider(
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            api_key=settings.llm_api_key,
            timeout_seconds=settings.request_timeout_seconds,
        )
    if settings.provider == "anthropic_compatible":
        return AnthropicCompatibleProvider(
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            api_key=settings.llm_api_key,
            timeout_seconds=settings.request_timeout_seconds,
        )
    raise ValueError(f"unsupported AI provider: {settings.provider}")
