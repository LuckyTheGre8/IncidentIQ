package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	// ErrAIUnavailable indicates the AI investigation service is unreachable, timed out, or unconfigured.
	ErrAIUnavailable = errors.New("ai investigation service unavailable")
	// ErrAIInvalidOutput indicates the AI investigation service returned malformed or schema-invalid output.
	ErrAIInvalidOutput = errors.New("ai investigation service returned invalid output")
)

const maxAIResponseBytes = 512 << 10 // 512 KiB

// ServiceContext carries bounded service ownership and runbook metadata.
type ServiceContext struct {
	ServiceID   *string `json:"service_id,omitempty"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Environment string  `json:"environment"`
	Tier        string  `json:"tier"`
	OwnerTeam   string  `json:"owner_team"`
	RunbookURL  string  `json:"runbook_url"`
}

// AlertSummary carries bounded alert context for AI analysis.
type AlertSummary struct {
	AlertEventID    string            `json:"alert_event_id"`
	Fingerprint     string            `json:"fingerprint"`
	Status          string            `json:"status"`
	Severity        string            `json:"severity"`
	Title           string            `json:"title"`
	SourceTimestamp string            `json:"source_timestamp"`
	Labels          map[string]string `json:"labels"`
}

// CorrelationSummary carries bounded correlation findings (never causal proof).
type CorrelationSummary struct {
	CorrelationType string `json:"correlation_type"`
	RuleName        string `json:"rule_name"`
	Reason          string `json:"reason"`
	ConfidenceLabel string `json:"confidence_label"`
	IsCausalProof   bool   `json:"is_causal_proof"`
}

// DeploymentSummary carries bounded deployment/change marker context.
type DeploymentSummary struct {
	DeploymentID string `json:"deployment_id"`
	ChangeType   string `json:"change_type"`
	Version      string `json:"version"`
	CommitSHA    string `json:"commit_sha"`
	Summary      string `json:"summary"`
	DeployedAt   string `json:"deployed_at"`
}

// EvidenceItemSummary carries bounded, redacted telemetry evidence with stable IDs.
type EvidenceItemSummary struct {
	EvidenceID       string         `json:"evidence_id"`
	SourceType       string         `json:"source_type"`
	QuerySummary     string         `json:"query_summary"`
	QueryWindowStart string         `json:"query_window_start"`
	QueryWindowEnd   string         `json:"query_window_end"`
	SourceRef        string         `json:"source_ref"`
	Status           string         `json:"status"`
	Truncated        bool           `json:"truncated"`
	Payload          map[string]any `json:"payload"`
}

// TimelineHighlight carries bounded incident timeline entries.
type TimelineHighlight struct {
	EventType string `json:"event_type"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"created_at"`
}

// EvidencePackage is the bounded, redacted payload sent to the Python AI service.
type EvidencePackage struct {
	SchemaVersion      string                `json:"schema_version"`
	OrganizationID     string                `json:"organization_id"`
	IncidentID         string                `json:"incident_id"`
	IncidentNumber     int64                 `json:"incident_number"`
	Title              string                `json:"title"`
	Description        string                `json:"description"`
	Severity           string                `json:"severity"`
	Status             string                `json:"status"`
	OpenedAt           string                `json:"opened_at"`
	Service            *ServiceContext       `json:"service,omitempty"`
	Alerts             []AlertSummary        `json:"alerts"`
	Correlations       []CorrelationSummary  `json:"correlations"`
	Deployments        []DeploymentSummary   `json:"deployments"`
	EvidenceItems      []EvidenceItemSummary `json:"evidence_items"`
	TimelineHighlights []TimelineHighlight   `json:"timeline_highlights"`
	PackageTruncated   bool                  `json:"package_truncated"`
}

// Hypothesis represents one ranked root-cause hypothesis linked to evidence IDs.
type Hypothesis struct {
	Rank                     int      `json:"rank"`
	Title                    string   `json:"title"`
	Explanation              string   `json:"explanation"`
	ConfidenceBand           string   `json:"confidence_band"`
	EvidenceStatus           string   `json:"evidence_status,omitempty"`
	SupportingEvidenceIDs    []string `json:"supporting_evidence_ids"`
	ContradictingEvidenceIDs []string `json:"contradicting_evidence_ids"`
}

// InvestigationReport is the validated advisory-only output returned by the AI service.
type InvestigationReport struct {
	SchemaVersion                string       `json:"schema_version"`
	AdvisoryOnly                 bool         `json:"advisory_only"`
	Provider                     string       `json:"provider"`
	Model                        string       `json:"model"`
	PromptVersion                string       `json:"prompt_version"`
	Summary                      string       `json:"summary"`
	Hypotheses                   []Hypothesis `json:"hypotheses"`
	ConfidenceBand               string       `json:"confidence_band"`
	UncertaintyExplanation       string       `json:"uncertainty_explanation"`
	RecommendedVerificationSteps []string     `json:"recommended_verification_steps"`
	HumanRemediationSuggestions  []string     `json:"human_remediation_suggestions"`
	MissingEvidence              []string     `json:"missing_evidence"`
	Limitations                  []string     `json:"limitations"`
}

// Client communicates with the standalone Python AI investigation service over HTTP.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient constructs a bounded HTTP client for the AI investigation service.
func NewClient(baseURL string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// Investigate submits a bounded EvidencePackage to POST /api/v1/investigate.
func (c *Client) Investigate(ctx context.Context, pkg EvidencePackage) (InvestigationReport, error) {
	if c == nil || c.baseURL == "" {
		return InvestigationReport{}, fmt.Errorf("%w: AI_ENGINE_URL is not configured", ErrAIUnavailable)
	}

	body, err := json.Marshal(pkg)
	if err != nil {
		return InvestigationReport{}, fmt.Errorf("marshal evidence package: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/investigate", bytes.NewReader(body))
	if err != nil {
		return InvestigationReport{}, fmt.Errorf("build ai request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return InvestigationReport{}, fmt.Errorf("%w: %v", ErrAIUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAIResponseBytes))
	if err != nil {
		return InvestigationReport{}, fmt.Errorf("%w: read response: %v", ErrAIUnavailable, err)
	}

	switch {
	case resp.StatusCode == http.StatusBadGateway:
		return InvestigationReport{}, fmt.Errorf("%w: status %d", ErrAIInvalidOutput, resp.StatusCode)
	case resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode >= 500:
		return InvestigationReport{}, fmt.Errorf("%w: status %d", ErrAIUnavailable, resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return InvestigationReport{}, fmt.Errorf("%w: unexpected status %d", ErrAIInvalidOutput, resp.StatusCode)
	}

	var report InvestigationReport
	if err := json.Unmarshal(respBytes, &report); err != nil {
		return InvestigationReport{}, fmt.Errorf("%w: decode response: %v", ErrAIInvalidOutput, err)
	}
	if report.SchemaVersion != "v1" || !report.AdvisoryOnly || len(report.Hypotheses) == 0 || strings.TrimSpace(report.Summary) == "" {
		return InvestigationReport{}, fmt.Errorf("%w: missing required v1 advisory report fields", ErrAIInvalidOutput)
	}
	return report, nil
}

// PostmortemDraftRequest carries a bounded EvidencePackage and optional InvestigationReport.
type PostmortemDraftRequest struct {
	Package             EvidencePackage      `json:"package"`
	InvestigationReport *InvestigationReport `json:"investigation_report,omitempty"`
}

// PostmortemDraft is the structured, human-reviewable postmortem draft returned by the AI service.
type PostmortemDraft struct {
	SchemaVersion            string   `json:"schema_version"`
	AdvisoryOnly             bool     `json:"advisory_only"`
	HumanReviewRequired      bool     `json:"human_review_required"`
	IncidentID               string   `json:"incident_id"`
	IncidentNumber           int64    `json:"incident_number"`
	Title                    string   `json:"title"`
	ImpactSummary            string   `json:"impact_summary"`
	ConfirmedFacts           []string `json:"confirmed_facts"`
	TimelineSummary          []string `json:"timeline_summary"`
	HypothesesAndUncertainty []string `json:"hypotheses_and_uncertainty"`
	ActionItems              []string `json:"action_items"`
	MissingEvidence          []string `json:"missing_evidence"`
	Limitations              []string `json:"limitations"`
	MarkdownDraft            string   `json:"markdown_draft"`
}

// DraftPostmortem calls POST /api/v1/postmortems/draft on the AI service.
func (c *Client) DraftPostmortem(ctx context.Context, reqPayload PostmortemDraftRequest) (PostmortemDraft, error) {
	if c == nil || c.baseURL == "" {
		return PostmortemDraft{}, fmt.Errorf("%w: AI_ENGINE_URL is not configured", ErrAIUnavailable)
	}

	body, err := json.Marshal(reqPayload)
	if err != nil {
		return PostmortemDraft{}, fmt.Errorf("marshal postmortem draft request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/postmortems/draft", bytes.NewReader(body))
	if err != nil {
		return PostmortemDraft{}, fmt.Errorf("build postmortem draft request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return PostmortemDraft{}, fmt.Errorf("%w: %v", ErrAIUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAIResponseBytes))
	if err != nil {
		return PostmortemDraft{}, fmt.Errorf("%w: read response: %v", ErrAIUnavailable, err)
	}

	if resp.StatusCode >= 500 {
		return PostmortemDraft{}, fmt.Errorf("%w: status %d", ErrAIUnavailable, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PostmortemDraft{}, fmt.Errorf("%w: unexpected status %d", ErrAIInvalidOutput, resp.StatusCode)
	}

	var draft PostmortemDraft
	if err := json.Unmarshal(respBytes, &draft); err != nil {
		return PostmortemDraft{}, fmt.Errorf("%w: decode postmortem draft: %v", ErrAIInvalidOutput, err)
	}
	if draft.SchemaVersion != "v1" || !draft.AdvisoryOnly || !draft.HumanReviewRequired || strings.TrimSpace(draft.MarkdownDraft) == "" {
		return PostmortemDraft{}, fmt.Errorf("%w: missing required v1 postmortem draft fields", ErrAIInvalidOutput)
	}
	return draft, nil
}

// ProviderHealth summarizes live AI provider availability without exposing API keys.
type ProviderHealth struct {
	Provider  string `json:"provider"`
	Model     string `json:"model"`
	Status    string `json:"status"`
	Reachable bool   `json:"reachable"`
	LocalOnly bool   `json:"local_only"`
	Detail    string `json:"detail,omitempty"`
}

// ProviderHealth queries GET /api/v1/providers/health on the AI investigation service.
func (c *Client) ProviderHealth(ctx context.Context) (ProviderHealth, error) {
	if c == nil || c.baseURL == "" {
		return ProviderHealth{
			Provider:  "unconfigured",
			Status:    "unconfigured",
			Reachable: false,
			LocalOnly: true,
			Detail:    "AI_ENGINE_URL is not configured",
		}, fmt.Errorf("%w: AI_ENGINE_URL is not configured", ErrAIUnavailable)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/providers/health", nil)
	if err != nil {
		return ProviderHealth{}, fmt.Errorf("build provider health request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ProviderHealth{
			Provider:  "unknown",
			Status:    "unavailable",
			Reachable: false,
			Detail:    "AI investigation engine unreachable",
		}, fmt.Errorf("%w: %v", ErrAIUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ProviderHealth{}, fmt.Errorf("%w: read health response: %v", ErrAIUnavailable, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProviderHealth{}, fmt.Errorf("%w: status %d", ErrAIUnavailable, resp.StatusCode)
	}
	var out ProviderHealth
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return ProviderHealth{}, fmt.Errorf("%w: decode provider health: %v", ErrAIInvalidOutput, err)
	}
	return out, nil
}
