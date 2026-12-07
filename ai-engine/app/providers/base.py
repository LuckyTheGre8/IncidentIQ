from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from app.schemas.contracts import EvidencePackage


class ProviderError(RuntimeError):
    """Base error for model provider failures."""


class ProviderTimeoutError(ProviderError):
    """Raised when a model provider request times out."""


class ProviderUnavailableError(ProviderError):
    """Raised when a model provider cannot be reached or returns 5xx/connection errors."""


class InvalidModelOutputError(ProviderError):
    """Raised when a model provider returns malformed or schema-invalid output."""


@dataclass(frozen=True)
class RawModelResult:
    """Raw and parsed JSON output returned by a ModelProvider."""

    provider: str
    model: str
    raw_text: str
    parsed_payload: dict[str, Any]


class ModelProvider(ABC):
    """Abstract interface for advisory investigation model providers."""

    provider_name: str
    model_name: str

    @abstractmethod
    async def generate_investigation(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        package: EvidencePackage,
    ) -> RawModelResult:
        """Generate a structured investigation payload for the given evidence package."""
