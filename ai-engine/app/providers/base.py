from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse

from app.schemas.contracts import EvidencePackage


def is_local_url(url: str) -> bool:
    """Return True when url targets loopback/local development interfaces."""
    host = (urlparse(url).hostname or "").strip().lower()
    return host in {"127.0.0.1", "localhost", "::1"}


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


@dataclass(frozen=True)
class ProviderHealthStatus:
    """Safe, secret-free diagnostic status for the active AI model provider."""

    provider: str
    model: str
    status: str
    reachable: bool
    local_only: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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

    async def check_health(self) -> ProviderHealthStatus:
        """Report safe connectivity and local-only posture without exposing secrets."""
        return ProviderHealthStatus(
            provider=self.provider_name,
            model=self.model_name,
            status="ok",
            reachable=True,
            local_only=True,
            detail="in-process deterministic provider ready",
        )
