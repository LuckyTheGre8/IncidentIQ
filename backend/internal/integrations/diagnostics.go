package integrations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ai"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/notifications"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

// AIHealthSummary reports AI provider health and masked target host metadata.
type AIHealthSummary struct {
	Configured bool              `json:"configured"`
	TargetHost string            `json:"target_host,omitempty"`
	Health     ai.ProviderHealth `json:"health"`
}

// TelemetrySummary exposes masked env defaults and tenant-scoped telemetry connection profiles.
type TelemetrySummary struct {
	EnvDefaults    map[string]string            `json:"env_defaults"`
	TenantProfiles []evidence.ConnectionProfile `json:"tenant_profiles"`
}

// NotificationSummary exposes registered notification channels and tenant destinations with masked secrets.
type NotificationSummary struct {
	RegisteredChannels []string                    `json:"registered_channels"`
	DestinationCount   int                         `json:"destination_count"`
	Destinations       []notifications.Destination `json:"destinations"`
}

// DiagnosticsReport aggregates masked integration status across AI, telemetry, and notifications.
type DiagnosticsReport struct {
	OrganizationID uuid.UUID           `json:"organization_id"`
	GeneratedAt    time.Time           `json:"generated_at"`
	AI             AIHealthSummary     `json:"ai"`
	Telemetry      TelemetrySummary    `json:"telemetry"`
	Notifications  NotificationSummary `json:"notifications"`
}

// ConnectionTestResult reports safe outcome, status code, and latency for a live integration check.
type ConnectionTestResult struct {
	Category   string    `json:"category"`
	TargetName string    `json:"target_name"`
	TargetHost string    `json:"target_host,omitempty"`
	Success    bool      `json:"success"`
	StatusCode int       `json:"status_code,omitempty"`
	LatencyMs  int64     `json:"latency_ms"`
	Detail     string    `json:"detail"`
	TestedAt   time.Time `json:"tested_at"`
}

// DiagnosticsService performs tenant-scoped integration inspection and rate-limited connection tests.
type DiagnosticsService struct {
	aiClient    *ai.Client
	aiBaseURL   string
	envPromURL  string
	envLokiURL  string
	envTempoURL string
	profiles    *evidence.ProfileRepository
	notifRepo   *notifications.Repository
	notifDisp   *notifications.Dispatcher
	audit       *audit.Repository
}

// NewDiagnosticsService constructs a DiagnosticsService.
func NewDiagnosticsService(
	aiClient *ai.Client,
	aiBaseURL, envPromURL, envLokiURL, envTempoURL string,
	profiles *evidence.ProfileRepository,
	notifRepo *notifications.Repository,
	notifDisp *notifications.Dispatcher,
	auditRepo *audit.Repository,
) *DiagnosticsService {
	return &DiagnosticsService{
		aiClient:    aiClient,
		aiBaseURL:   strings.TrimSpace(aiBaseURL),
		envPromURL:  strings.TrimSpace(envPromURL),
		envLokiURL:  strings.TrimSpace(envLokiURL),
		envTempoURL: strings.TrimSpace(envTempoURL),
		profiles:    profiles,
		notifRepo:   notifRepo,
		notifDisp:   notifDisp,
		audit:       auditRepo,
	}
}

func safeHostOnly(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "configured"
	}
	return fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
}

// BuildDiagnostics aggregates masked integration health across AI, telemetry, and notifications.
func (s *DiagnosticsService) BuildDiagnostics(ctx context.Context, orgID uuid.UUID) (DiagnosticsReport, error) {
	if s == nil {
		return DiagnosticsReport{}, errors.New("diagnostics service unavailable")
	}

	aiSummary := AIHealthSummary{
		Configured: s.aiBaseURL != "",
		TargetHost: safeHostOnly(s.aiBaseURL),
		Health: ai.ProviderHealth{
			Provider:  "unconfigured",
			Status:    "unconfigured",
			LocalOnly: true,
		},
	}
	if s.aiClient != nil && s.aiBaseURL != "" {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		health, hErr := s.aiClient.ProviderHealth(probeCtx)
		cancel()
		if hErr != nil {
			health.Status = "unavailable"
			health.Reachable = false
			health.Detail = security.RedactText(hErr.Error())
		}
		aiSummary.Health = health
	}

	envDefaults := map[string]string{
		evidence.SourcePrometheus: safeHostOnly(s.envPromURL),
		evidence.SourceLoki:       safeHostOnly(s.envLokiURL),
		evidence.SourceTempo:      safeHostOnly(s.envTempoURL),
	}
	var profiles []evidence.ConnectionProfile
	if s.profiles != nil {
		loaded, err := s.profiles.ListProfiles(ctx, orgID)
		if err != nil {
			return DiagnosticsReport{}, err
		}
		profiles = loaded
	} else {
		profiles = []evidence.ConnectionProfile{}
	}

	channels := []string{}
	if s.notifDisp != nil {
		channels = s.notifDisp.RegisteredChannels()
	}
	var dests []notifications.Destination
	if s.notifRepo != nil {
		loaded, err := s.notifRepo.ListDestinations(ctx, orgID)
		if err != nil {
			return DiagnosticsReport{}, err
		}
		dests = loaded
	} else {
		dests = []notifications.Destination{}
	}

	return DiagnosticsReport{
		OrganizationID: orgID,
		GeneratedAt:    time.Now().UTC(),
		AI:             aiSummary,
		Telemetry: TelemetrySummary{
			EnvDefaults:    envDefaults,
			TenantProfiles: profiles,
		},
		Notifications: NotificationSummary{
			RegisteredChannels: channels,
			DestinationCount:   len(dests),
			Destinations:       dests,
		},
	}, nil
}

// TestAIProvider performs a bounded read-only AI provider health probe and audits the test.
func (s *DiagnosticsService) TestAIProvider(ctx context.Context, orgID, actorUserID uuid.UUID, requestID string) (ConnectionTestResult, error) {
	if s == nil || s.aiClient == nil {
		return ConnectionTestResult{}, errors.New("ai diagnostics unavailable")
	}
	start := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	health, err := s.aiClient.ProviderHealth(probeCtx)
	latencyMs := time.Since(start).Milliseconds()

	res := ConnectionTestResult{
		Category:   "ai",
		TargetName: health.Provider,
		TargetHost: safeHostOnly(s.aiBaseURL),
		Success:    err == nil && health.Reachable,
		LatencyMs:  latencyMs,
		Detail:     health.Detail,
		TestedAt:   time.Now().UTC(),
	}
	if err != nil {
		res.Success = false
		res.Detail = security.RedactText(err.Error())
	} else if res.Detail == "" {
		res.Detail = fmt.Sprintf("provider=%s status=%s local_only=%t", health.Provider, health.Status, health.LocalOnly)
	}
	s.recordTestAudit(ctx, orgID, actorUserID, requestID, "ai_provider", health.Provider, res.Success, res.Detail)
	return res, nil
}

// TestTelemetryProfile checks connectivity against a tenant-scoped telemetry connection profile's readiness endpoint.
func (s *DiagnosticsService) TestTelemetryProfile(ctx context.Context, orgID, actorUserID, profileID uuid.UUID, requestID string) (ConnectionTestResult, error) {
	if s == nil || s.profiles == nil {
		return ConnectionTestResult{}, errors.New("telemetry profile diagnostics unavailable")
	}
	resolved, err := s.profiles.ResolveProfile(ctx, orgID, profileID)
	if err != nil {
		return ConnectionTestResult{}, err
	}

	probePath := "/ready"
	if resolved.Profile.BackendType == evidence.SourcePrometheus {
		probePath = "/-/ready"
	}
	targetURL := strings.TrimRight(resolved.Profile.BaseURL, "/") + probePath

	start := time.Now()
	probeTimeout := time.Duration(resolved.Profile.TimeoutMs) * time.Millisecond
	if probeTimeout <= 0 || probeTimeout > 5*time.Second {
		probeTimeout = 5 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	client := evidence.NewProfileHTTPClient(resolved)
	req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
	if reqErr != nil {
		return ConnectionTestResult{}, reqErr
	}
	resp, doErr := client.Do(req)
	latencyMs := time.Since(start).Milliseconds()

	res := ConnectionTestResult{
		Category:   "telemetry:" + resolved.Profile.BackendType,
		TargetName: resolved.Profile.Name,
		TargetHost: safeHostOnly(resolved.Profile.BaseURL),
		LatencyMs:  latencyMs,
		TestedAt:   time.Now().UTC(),
	}
	if doErr != nil {
		res.Success = false
		res.Detail = "connection failed for host " + safeHostOnly(resolved.Profile.BaseURL)
	} else {
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.ReadAll(io.LimitReader(resp.Body, 2048))
		res.StatusCode = resp.StatusCode
		res.Success = resp.StatusCode >= 200 && resp.StatusCode < 300
		res.Detail = fmt.Sprintf("readiness endpoint returned HTTP %d", resp.StatusCode)
	}
	s.recordTestAudit(ctx, orgID, actorUserID, requestID, "telemetry_connection_profile", profileID.String(), res.Success, res.Detail)
	return res, nil
}

// TestNotificationDestination sends a synthetic ping through the destination's registered adapter.
func (s *DiagnosticsService) TestNotificationDestination(ctx context.Context, orgID, actorUserID, destID uuid.UUID, requestID string) (ConnectionTestResult, error) {
	if s == nil || s.notifDisp == nil {
		return ConnectionTestResult{}, errors.New("notification diagnostics unavailable")
	}
	start := time.Now()
	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	dest, err := s.notifDisp.TestDestination(testCtx, orgID, destID)
	if err != nil && dest.ID == uuid.Nil {
		return ConnectionTestResult{}, err
	}
	latencyMs := time.Since(start).Milliseconds()

	host := ""
	if urlVal := dest.TargetConfig["url"]; urlVal != "" {
		host = safeHostOnly(urlVal)
	}
	res := ConnectionTestResult{
		Category:   "notifications:" + dest.Channel,
		TargetName: dest.Name,
		TargetHost: host,
		Success:    err == nil,
		LatencyMs:  latencyMs,
		Detail:     "synthetic connection test succeeded",
		TestedAt:   time.Now().UTC(),
	}
	if err != nil {
		res.Success = false
		res.Detail = security.RedactText(err.Error())
	}
	s.recordTestAudit(ctx, orgID, actorUserID, requestID, "notification_destination", destID.String(), res.Success, res.Detail)
	return res, nil
}

func (s *DiagnosticsService) recordTestAudit(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	requestID, resourceType, resourceID string,
	success bool,
	detail string,
) {
	if s.audit == nil {
		return
	}
	outcome := "success"
	if !success {
		outcome = "failure"
	}
	_, _ = s.audit.Append(ctx, audit.AppendParams{
		OrganizationID: orgID,
		ActorUserID:    &actorUserID,
		ActorType:      "user",
		Action:         "integration.connection_tested",
		ResourceType:   resourceType,
		ResourceID:     resourceID,
		Outcome:        outcome,
		RequestID:      requestID,
		Metadata: map[string]any{
			"detail": security.RedactText(detail),
		},
	})
}
