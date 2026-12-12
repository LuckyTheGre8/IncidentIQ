export type Role = "owner" | "admin" | "responder" | "viewer";

export type IncidentStatus =
  | "open"
  | "acknowledged"
  | "investigating"
  | "resolved"
  | "closed";

export type IncidentSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    request_id?: string;
  };
}

export interface Principal {
  user_id?: string;
  subject: string;
  email: string;
  display_name: string;
  auth_method: string;
}

export interface MembershipSummary {
  organization_id: string;
  organization_slug: string;
  organization_name: string;
  role: Role;
  status: string;
}

export interface MeResponse {
  user: Principal;
  memberships: MembershipSummary[];
}

export interface Service {
  id: string;
  organization_id: string;
  slug: string;
  name: string;
  environment: string;
  tier: string;
  owner_team: string;
  runbook_url: string;
  tags: Record<string, string>;
  created_at: string;
  updated_at: string;
}

export interface Incident {
  id: string;
  organization_id: string;
  service_id?: string;
  incident_number: number;
  title: string;
  description: string;
  status: IncidentStatus;
  severity: IncidentSeverity;
  assignee_user_id?: string;
  opened_at: string;
  acknowledged_at?: string;
  resolved_at?: string;
  closed_at?: string;
  created_at: string;
  updated_at: string;
}

export interface AlertEvent {
  id: string;
  organization_id: string;
  fingerprint: string;
  status: string;
  severity: string;
  title: string;
  service_slug?: string;
  source_timestamp: string;
  created_at: string;
}

export interface Deployment {
  id: string;
  organization_id: string;
  service_id: string;
  environment: string;
  change_type: string;
  version: string;
  commit_sha?: string;
  summary?: string;
  actor?: string;
  source: string;
  deployed_at: string;
  created_at: string;
}

export interface EvidenceItem {
  id: string;
  organization_id: string;
  incident_id: string;
  service_id?: string;
  evidence_id: string;
  source_type: "prometheus" | "loki" | "tempo";
  query_summary: string;
  query_window_start: string;
  query_window_end: string;
  source_ref?: string;
  status: "ok" | "partial" | "unavailable";
  truncated: boolean;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface InvestigationHypothesis {
  rank: number;
  title: string;
  explanation: string;
  confidence_band: "low" | "medium" | "high";
  evidence_status?: "grounded" | "unsupported";
  supporting_evidence_ids: string[];
  contradicting_evidence_ids: string[];
}

export interface InvestigationReport {
  schema_version: string;
  advisory_only: boolean;
  provider: string;
  model: string;
  prompt_version: string;
  summary: string;
  hypotheses: InvestigationHypothesis[];
  confidence_band: "low" | "medium" | "high";
  uncertainty_explanation: string;
  recommended_verification_steps?: string[];
  human_remediation_suggestions?: string[];
  missing_evidence?: string[];
  limitations?: string[];
}

export interface Investigation {
  id: string;
  organization_id: string;
  incident_id: string;
  status: "completed" | "unavailable" | "failed";
  advisory_only: boolean;
  provider?: string;
  model?: string;
  confidence_band: string;
  summary?: string;
  report?: InvestigationReport;
  error_message?: string;
  evidence_count: number;
  package_truncated: boolean;
  created_at: string;
}

export interface Postmortem {
  id: string;
  organization_id: string;
  incident_id: string;
  status: "draft" | "reviewed";
  advisory_only: boolean;
  human_review_required: boolean;
  title: string;
  impact_summary: string;
  confirmed_facts: string[];
  timeline_summary: string[];
  hypotheses_and_uncertainty: string[];
  action_items: string[];
  missing_evidence: string[];
  limitations: string[];
  markdown_draft: string;
  created_at: string;
}

export interface TopologyGraph {
  organization_id?: string;
  environment?: string;
  nodes: Array<{
    service_id: string;
    slug: string;
    name: string;
    environment: string;
    tier: string;
    owner_team?: string;
  }>;
  edges: Array<{
    id?: string;
    source_service_id: string;
    source_slug?: string;
    target_service_id: string;
    target_slug?: string;
    environment: string;
    provenance: "declared" | "observed";
    created_at?: string;
  }>;
}

export interface IncidentAlertRef {
  alert_event_id: string;
  fingerprint: string;
  status: string;
  severity: string;
  title: string;
  source_timestamp: string;
  linked_at: string;
}

export interface CorrelationFinding {
  id: string;
  correlation_type: string;
  rule_name: string;
  reason: string;
  confidence_label: string;
  is_causal_proof: boolean;
  disclaimer?: string;
  related_service_id?: string;
  deployment_id?: string;
}

export interface IncidentDetailResponse {
  incident: Incident;
  alerts: IncidentAlertRef[];
  correlations: CorrelationFinding[];
}

export interface TimelineEvent {
  id: string;
  organization_id: string;
  incident_id: string;
  actor_user_id?: string;
  actor_type: string;
  event_type: string;
  summary: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface SLOComplianceReport {
  definition_id: string;
  service_id: string;
  name: string;
  sli_type: "availability" | "latency_p99" | "incident_free_time";
  window_start: string;
  window_end: string;
  window_days: number;
  target_percent: number;
  observed_percent?: number;
  error_budget_minutes: number;
  error_budget_remaining_minutes?: number;
  error_budget_consumed_percent?: number;
  burn_rate?: number;
  outage_minutes?: number;
  data_status: "ok" | "partial" | "insufficient_data";
  formula: string;
  timestamp_source: string;
  exclusions_applied: string[];
  limitations: string[];
}

export interface LifecycleMetrics {
  total_incidents: number;
  active_incidents: number;
  resolved_or_closed_incidents: number;
  mttd_seconds?: number;
  mtta_seconds?: number;
  mttr_seconds?: number;
  mttd_sample_count: number;
  mtta_sample_count: number;
  mttr_sample_count: number;
  missing_alert_source_count: number;
  excluded_skew_count: number;
  formulas: Record<string, string>;
  timestamp_sources: Record<string, string>;
}

export interface ReliabilityReport {
  organization_id: string;
  window_start: string;
  window_end: string;
  window_days: number;
  lifecycle: LifecycleMetrics;
  by_severity: Record<string, number>;
  daily_trend: Array<{
    date: string;
    total_count: number;
    critical_or_high_count: number;
  }>;
  by_service: Array<{
    service_id: string;
    service_slug: string;
    service_name: string;
    incident_count: number;
    active_count: number;
    mtta_seconds?: number;
    mttr_seconds?: number;
  }>;
  slo_compliance: SLOComplianceReport[];
  limitations: string[];
}

export interface ItemsResponse<T> {
  items: T[];
}
