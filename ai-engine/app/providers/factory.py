from __future__ import annotations

from app.config import AISettings
from app.providers.base import ModelProvider, ProviderUnavailableError
from app.providers.mock import MockModelProvider


def build_provider(settings: AISettings) -> ModelProvider:
    """Instantiate the configured ModelProvider."""
    if settings.provider == "mock":
        return MockModelProvider()
    if settings.provider == "openai_compatible":
        raise ProviderUnavailableError(
            "openai_compatible provider is not configured in this build step"
        )
    raise ValueError(f"unsupported AI provider: {settings.provider}")
