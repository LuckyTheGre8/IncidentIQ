from __future__ import annotations

import json
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from app.analysis import generate_postmortem_draft
from app.config import AISettings
from app.providers.base import (
    InvalidModelOutputError,
    ProviderHealthStatus,
    ProviderTimeoutError,
    ProviderUnavailableError,
    is_local_url,
)
from app.schemas.contracts import (
    EvidencePackage,
    InvestigationReport,
    PostmortemDraft,
    PostmortemDraftRequest,
    SCHEMA_VERSION,
)


def create_router(settings: AISettings, analyzer=None) -> APIRouter:
    router = APIRouter()

    @router.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "alive", "service": "incidentiq-ai-engine"}

    @router.get("/ready")
    async def ready() -> dict[str, str]:
        return {
            "status": "ready",
            "provider": settings.provider,
            "model": settings.llm_model,
            "schema_version": SCHEMA_VERSION,
        }

    @router.get("/api/v1/providers/health")
    async def provider_health() -> dict[str, object]:
        provider = getattr(analyzer, "provider", None) if analyzer is not None else None
        if provider is None:
            return ProviderHealthStatus(
                provider=settings.provider,
                model=settings.llm_model,
                status="uninitialized",
                reachable=False,
                local_only=(settings.provider == "mock" or is_local_url(settings.llm_base_url)),
                detail="provider analyzer is not initialized",
            ).to_dict()
        health_status = await provider.check_health()
        return health_status.to_dict()

    @router.post("/api/v1/investigate", response_model=InvestigationReport)
    async def investigate(request: Request) -> InvestigationReport:
        raw_body = await request.body()
        if len(raw_body) > settings.max_payload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Evidence package exceeds {settings.max_payload_bytes} byte limit",
            )
        try:
            payload_obj = json.loads(raw_body)
            package = EvidencePackage.model_validate(payload_obj)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid evidence package: {exc}",
            ) from exc

        if analyzer is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Investigation analyzer is not initialized",
            )

        try:
            return await analyzer.investigate(package)
        except ProviderTimeoutError as exc:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail=str(exc),
            ) from exc
        except ProviderUnavailableError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except InvalidModelOutputError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=str(exc),
            ) from exc

    @router.post("/api/v1/postmortems/draft", response_model=PostmortemDraft)
    async def draft_postmortem(request: Request) -> PostmortemDraft:
        raw_body = await request.body()
        if len(raw_body) > settings.max_payload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Postmortem request exceeds {settings.max_payload_bytes} byte limit",
            )
        try:
            payload_obj = json.loads(raw_body)
            req = PostmortemDraftRequest.model_validate(payload_obj)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid postmortem request: {exc}",
            ) from exc

        return generate_postmortem_draft(req.package, req.investigation_report)

    return router
