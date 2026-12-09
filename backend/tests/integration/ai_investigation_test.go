//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ai"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func TestAIInvestigationPersistenceRedactionAndUnavailableSurfacing(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)
	depRepo := deployments.NewRepository(pool, svcRepo)

	orgA, _ := orgsRepo.CreateOrganization(ctx, "ai-org-a", "AI Org A")
	orgB, _ := orgsRepo.CreateOrganization(ctx, "ai-org-b", "AI Org B")
	respA, _ := orgsRepo.CreateUser(ctx, "ai-resp@example.com", "AI Responder", nil)
	viewA, _ := orgsRepo.CreateUser(ctx, "ai-view@example.com", "AI Viewer", nil)
	adminB, _ := orgsRepo.CreateUser(ctx, "ai-orgb@example.com", "AI OrgB Admin", nil)
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewA.ID, organizations.RoleViewer, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, adminB.ID, organizations.RoleAdmin, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}
	_, err = depRepo.CreateDeployment(ctx, orgA.ID, deployments.CreateParams{
		ServiceID: svcA.ID, Environment: "demo", ChangeType: deployments.ChangeTypeDeployment,
		Version: "v2.0.1", Summary: "deploy with api_key=sk_test_secret_123456", DeployedAt: time.Now().UTC().Add(-10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}

	var incA incidents.Incident
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	incA, err = incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
		ServiceID:   &svcA.ID,
		Title:       "Checkout latency surge Bearer topsecretvalue",
		Description: "Errors observed after deploy",
		Severity:    incidents.SeverityHigh,
		OpenedAt:    time.Now().UTC().Add(-5 * time.Minute),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create incA: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit incA: %v", err)
	}

	var failAI atomic.Bool
	var seenPackage string
	aiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		seenPackage = string(bodyBytes)
		if failAI.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/postmortems/draft" {
			_, _ = w.Write([]byte(`{
				"schema_version":"v1",
				"advisory_only":true,
				"human_review_required":true,
				"incident_id":"` + incA.ID.String() + `",
				"incident_number":1,
				"title":"Checkout latency surge",
				"impact_summary":"Checkout API experienced elevated latency.",
				"confirmed_facts":["Incident opened with severity high."],
				"timeline_summary":["incident_opened"],
				"hypotheses_and_uncertainty":["Hypothesis #1 [unsupported, confidence=low]: Recent deploy v2.0.1"],
				"action_items":["[Human Review] Verify rollback readiness."],
				"missing_evidence":["No prometheus evidence items attached."],
				"limitations":["Human review required."],
				"markdown_draft":"# Postmortem Draft\n## Confirmed Facts\n- Incident opened.\n## Hypotheses & Uncertainty\n- Hypothesis #1\n## Action Items\n- [ ] Verify rollback."
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"schema_version":"v1",
			"advisory_only":true,
			"provider":"mock",
			"model":"mock-deterministic-v1",
			"prompt_version":"v1",
			"summary":"Advisory triage for Checkout latency surge.",
			"hypotheses":[{
				"rank":1,
				"title":"Recent deployment v2.0.1 may correlate with error surge",
				"explanation":"Deployment occurred near incident start; human verification required.",
				"confidence_band":"medium",
				"supporting_evidence_ids":[],
				"contradicting_evidence_ids":[]
			}],
			"confidence_band":"medium",
			"uncertainty_explanation":"Temporal proximity is not causal proof.",
			"recommended_verification_steps":["Inspect service metrics and logs."],
			"human_remediation_suggestions":["Prepare rollback if regression confirmed."],
			"missing_evidence":["No prometheus evidence items attached."],
			"limitations":["Advisory-only mock response."]
		}`))
	}))
	defer aiMock.Close()

	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-test-local-dev-secret-32chars"
		case "WEBHOOK_SHARED_SECRET":
			return "integration-webhook-secret-32chars"
		case "AI_ENGINE_URL":
			return aiMock.URL
		case "AI_REQUEST_TIMEOUT":
			return "5s"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	authn, _ := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	devAuth := authn.(*auth.LocalDevAuthenticator)

	srv := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfg, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srv.Close()
	client := srv.Client()

	tokResp, _ := devAuth.IssueToken("sub-ai-resp", "ai-resp@example.com", "AI Responder", time.Hour)
	tokView, _ := devAuth.IssueToken("sub-ai-view", "ai-view@example.com", "AI Viewer", time.Hour)
	tokOrgB, _ := devAuth.IssueToken("sub-ai-orgb", "ai-orgb@example.com", "AI OrgB Admin", time.Hour)

	invBase := srv.URL + "/api/v1/incidents/" + incA.ID.String() + "/investigations"

	// 1. RBAC & tenant isolation
	if r := doAuthRequest(t, client, http.MethodPost, invBase, tokView, orgA.ID.String(), map[string]any{}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer POST /investigations expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, invBase, tokOrgB, orgB.ID.String(), nil); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant GET /investigations expected 404, got %d", r.StatusCode)
	}

	// 2. Successful AI investigation persists advisory report and redacts secrets before sending
	resp := doAuthRequest(t, client, http.MethodPost, invBase, tokResp, orgA.ID.String(), map[string]any{})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /investigations expected 201, got %d: %s", resp.StatusCode, string(body))
	}
	var created ai.Investigation
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode investigation: %v", err)
	}
	if created.Status != ai.StatusCompleted || !created.AdvisoryOnly || created.Report == nil {
		t.Fatalf("unexpected investigation: %+v", created)
	}
	if strings.Contains(seenPackage, "sk_test_secret_123456") || strings.Contains(seenPackage, "topsecretvalue") {
		t.Fatalf("expected secrets redacted in evidence package sent to AI, got %s", seenPackage)
	}

	// 3. GET /investigations/{id} retrieves persisted record
	getResp := doAuthRequest(t, client, http.MethodGet, invBase+"/"+created.ID.String(), tokView, orgA.ID.String(), nil)
	defer func() { _ = getResp.Body.Close() }()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /investigations/{id} expected 200, got %d", getResp.StatusCode)
	}

	// 4. Provider unavailable surfaces 503, records unavailable attempt, and preserves incident
	failAI.Store(true)
	unavailResp := doAuthRequest(t, client, http.MethodPost, invBase, tokResp, orgA.ID.String(), map[string]any{})
	defer func() { _ = unavailResp.Body.Close() }()
	if unavailResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when AI provider unavailable, got %d", unavailResp.StatusCode)
	}

	listResp := doAuthRequest(t, client, http.MethodGet, invBase, tokResp, orgA.ID.String(), nil)
	defer func() { _ = listResp.Body.Close() }()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /investigations expected 200, got %d", listResp.StatusCode)
	}
	var listBody struct {
		Items []ai.Investigation `json:"items"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listBody); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listBody.Items) != 2 || listBody.Items[0].Status != ai.StatusUnavailable {
		t.Fatalf("expected newest attempt status=unavailable alongside completed, got %+v", listBody.Items)
	}

	incResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/incidents/"+incA.ID.String(), tokView, orgA.ID.String(), nil)
	defer func() { _ = incResp.Body.Close() }()
	if incResp.StatusCode != http.StatusOK {
		t.Fatalf("expected incident preserved (200) after AI outage, got %d", incResp.StatusCode)
	}

	// 5. Postmortem draft persistence, separation of facts/hypotheses/actions, RBAC & tenant isolation
	failAI.Store(false)
	pmURL := srv.URL + "/api/v1/incidents/" + incA.ID.String() + "/postmortems"
	if r := doAuthRequest(t, client, http.MethodPost, pmURL+"/draft", tokView, orgA.ID.String(), map[string]any{}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer POST /postmortems/draft expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, pmURL, tokOrgB, orgB.ID.String(), nil); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant GET /postmortems expected 404, got %d", r.StatusCode)
	}
	pmResp := doAuthRequest(t, client, http.MethodPost, pmURL+"/draft", tokResp, orgA.ID.String(), map[string]any{})
	defer func() { _ = pmResp.Body.Close() }()
	if pmResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(pmResp.Body)
		t.Fatalf("POST /postmortems/draft expected 201, got %d: %s", pmResp.StatusCode, string(body))
	}
	var createdPM ai.Postmortem
	if err := json.NewDecoder(pmResp.Body).Decode(&createdPM); err != nil {
		t.Fatalf("decode postmortem: %v", err)
	}
	if createdPM.Status != "draft" || !createdPM.HumanReviewRequired || len(createdPM.ConfirmedFacts) == 0 || len(createdPM.HypothesesAndUncertainty) == 0 || len(createdPM.ActionItems) == 0 {
		t.Fatalf("unexpected postmortem draft: %+v", createdPM)
	}
	listPMResp := doAuthRequest(t, client, http.MethodGet, pmURL, tokView, orgA.ID.String(), nil)
	defer func() { _ = listPMResp.Body.Close() }()
	if listPMResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /postmortems expected 200, got %d", listPMResp.StatusCode)
	}
}
