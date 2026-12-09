from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "v1"


class ServiceContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_id: str | None = None
    slug: str = Field(default="", max_length=128)
    name: str = Field(default="", max_length=256)
    environment: str = Field(default="", max_length=64)
    tier: str = Field(default="", max_length=64)
    owner_team: str = Field(default="", max_length=128)
    runbook_url: str = Field(default="", max_length=512)


class AlertSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_event_id: str = Field(min_length=1, max_length=64)
    fingerprint: str = Field(min_length=1, max_length=128)
    status: str = Field(min_length=1, max_length=32)
    severity: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=300)
    source_timestamp: str = Field(min_length=1, max_length=64)
    labels: dict[str, str] = Field(default_factory=dict)


class CorrelationSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_type: str = Field(min_length=1, max_length=64)
    rule_name: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=1000)
    confidence_label: str = Field(min_length=1, max_length=64)
    is_causal_proof: Literal[False] = False


class DeploymentSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deployment_id: str = Field(min_length=1, max_length=64)
    change_type: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=128)
    commit_sha: str = Field(default="", max_length=128)
    summary: str = Field(default="", max_length=512)
    deployed_at: str = Field(min_length=1, max_length=64)


class EvidenceItemSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1, max_length=64)
    source_type: Literal["prometheus", "loki", "tempo"]
    query_summary: str = Field(min_length=1, max_length=1000)
    query_window_start: str = Field(min_length=1, max_length=64)
    query_window_end: str = Field(min_length=1, max_length=64)
    source_ref: str = Field(default="", max_length=1024)
    status: Literal["ok", "partial", "unavailable"]
    truncated: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)


class TimelineHighlight(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=1000)
    created_at: str = Field(min_length=1, max_length=64)


class EvidencePackage(BaseModel):
    """Bounded, redacted investigation payload sent by the Go control plane."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["v1"] = "v1"
    organization_id: str = Field(min_length=1, max_length=64)
    incident_id: str = Field(min_length=1, max_length=64)
    incident_number: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=4000)
    severity: str = Field(min_length=1, max_length=32)
    status: str = Field(min_length=1, max_length=32)
    opened_at: str = Field(min_length=1, max_length=64)
    service: ServiceContext | None = None
    alerts: list[AlertSummary] = Field(default_factory=list, max_length=25)
    correlations: list[CorrelationSummary] = Field(default_factory=list, max_length=25)
    deployments: list[DeploymentSummary] = Field(default_factory=list, max_length=20)
    evidence_items: list[EvidenceItemSummary] = Field(default_factory=list, max_length=40)
    timeline_highlights: list[TimelineHighlight] = Field(default_factory=list, max_length=25)
    package_truncated: bool = False


class Hypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rank: int = Field(ge=1, le=5)
    title: str = Field(min_length=1, max_length=200)
    explanation: str = Field(min_length=1, max_length=2000)
    confidence_band: Literal["low", "medium", "high"]
    evidence_status: Literal["grounded", "unsupported"] = "grounded"
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=20)


class InvestigationReport(BaseModel):
    """Structured, evidence-linked, advisory-only AI investigation output."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["v1"] = "v1"
    advisory_only: Literal[True] = True
    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    prompt_version: str = Field(min_length=1, max_length=32)
    summary: str = Field(min_length=1, max_length=2000)
    hypotheses: list[Hypothesis] = Field(min_length=1, max_length=5)
    confidence_band: Literal["low", "medium", "high"]
    uncertainty_explanation: str = Field(min_length=1, max_length=1500)
    recommended_verification_steps: list[str] = Field(default_factory=list, max_length=10)
    human_remediation_suggestions: list[str] = Field(default_factory=list, max_length=10)
    missing_evidence: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)


class PostmortemDraftRequest(BaseModel):
    """Input payload for generating a human-reviewable postmortem draft."""

    model_config = ConfigDict(extra="forbid")

    package: EvidencePackage
    investigation_report: InvestigationReport | None = None


class PostmortemDraft(BaseModel):
    """Structured postmortem draft separating confirmed facts, hypotheses, and action items."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["v1"] = "v1"
    advisory_only: Literal[True] = True
    human_review_required: Literal[True] = True
    incident_id: str = Field(min_length=1, max_length=64)
    incident_number: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=300)
    impact_summary: str = Field(min_length=1, max_length=2000)
    confirmed_facts: list[str] = Field(default_factory=list, max_length=25)
    timeline_summary: list[str] = Field(default_factory=list, max_length=25)
    hypotheses_and_uncertainty: list[str] = Field(default_factory=list, max_length=15)
    action_items: list[str] = Field(default_factory=list, max_length=15)
    missing_evidence: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)
    markdown_draft: str = Field(min_length=1, max_length=16000)
