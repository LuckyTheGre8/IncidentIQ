from __future__ import annotations

import json
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from app.config import AISettings
from app.schemas.contracts import (
    EvidencePackage,
    Hypothesis,
    InvestigationReport,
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

        if analyzer is not None:
            return await analyzer.investigate(package)

        # Baseline contract response until provider abstraction is wired in Commit 62+.
        evidence_ids = [item.evidence_id for item in package.evidence_items[:5]]
        return InvestigationReport(
            schema_version="v1",
            advisory_only=True,
            provider=settings.provider,
            model=settings.llm_model,
            prompt_version="v1",
            summary=f"Contract validated for incident #{package.incident_number}: {package.title}",
            hypotheses=[
                Hypothesis(
                    rank=1,
                    title="Evidence package received; provider analysis pending",
                    explanation="Baseline contract endpoint validated bounded incident evidence.",
                    confidence_band="low",
                    supporting_evidence_ids=evidence_ids,
                )
            ],
            confidence_band="low",
            uncertainty_explanation="Baseline schema validation only; model provider not yet attached.",
            recommended_verification_steps=["Verify service metrics and recent deployments manually."],
            human_remediation_suggestions=["Human approval required before any operational change."],
            missing_evidence=[],
            limitations=["Advisory-only output; provider analysis not attached in bootstrap commit."],
        )

    return router
