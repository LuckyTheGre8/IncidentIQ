//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/analytics"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/slo"
)

func TestSLOComplianceAndReliabilityAnalyticsIntegration(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	orgA, _ := orgsRepo.CreateOrganization(ctx, "slo-org-a", "SLO Org A")
	orgB, _ := orgsRepo.CreateOrganization(ctx, "slo-org-b", "SLO Org B")
	adminA, _ := orgsRepo.CreateUser(ctx, "slo-admin@example.com", "SLO Admin", nil)
	respA, _ := orgsRepo.CreateUser(ctx, "slo-resp@example.com", "SLO Responder", nil)
	adminB, _ := orgsRepo.CreateUser(ctx, "slo-orgb@example.com", "SLO OrgB Admin", nil)
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, adminA.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, adminB.ID, organizations.RoleAdmin, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	now := time.Now().UTC()
	openedAt := now.Add(-30 * time.Minute)
	ackedAt := openedAt.Add(2 * time.Minute)
	resolvedAt := openedAt.Add(10 * time.Minute)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	incA, err := incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
		ServiceID:   &svcA.ID,
		Title:       "Checkout degradation",
		Description: "SLO test incident",
		Severity:    incidents.SeverityHigh,
		OpenedAt:    openedAt,
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create incA: %v", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE incidents
		SET status = 'resolved', acknowledged_at = $2, resolved_at = $3
		WHERE id = $1
	`, incA.ID, ackedAt, resolvedAt); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("update incident lifecycle timestamps: %v", err)
	}
	// Seed an informational incident that should be excluded from incident_free_time SLO.
	incInfo, err := incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
		ServiceID: &svcA.ID,
		Title:     "Informational deploy notice",
		Severity:  incidents.SeverityInformational,
		OpenedAt:  now.Add(-20 * time.Minute),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create informational inc: %v", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET status = 'resolved', resolved_at = $2 WHERE id = $1`, incInfo.ID, now.Add(-5*time.Minute)); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("resolve info inc: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit incidents: %v", err)
	}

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

	tokAdmin, _ := devAuth.IssueToken("sub-s-admin", "slo-admin@example.com", "SLO Admin", time.Hour)
	tokResp, _ := devAuth.IssueToken("sub-s-resp", "slo-resp@example.com", "SLO Responder", time.Hour)
	tokOrgB, _ := devAuth.IssueToken("sub-s-orgb", "slo-orgb@example.com", "SLO OrgB Admin", time.Hour)

	slosURL := srv.URL + "/api/v1/slos"

	// 1. RBAC & tenant isolation
	if r := doAuthRequest(t, client, http.MethodPost, slosURL, tokResp, orgA.ID.String(), map[string]any{
		"service_id": svcA.ID.String(), "name": "uptime", "sli_type": "incident_free_time", "target_percent": 99.9, "window_days": 30,
	}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST /slos expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodPost, slosURL, tokOrgB, orgB.ID.String(), map[string]any{
		"service_id": svcA.ID.String(), "name": "uptime", "sli_type": "incident_free_time", "target_percent": 99.9, "window_days": 30,
	}); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant POST /slos with foreign service expected 404, got %d", r.StatusCode)
	}

	// 2. Create incident_free_time and availability SLOs
	createResp := doAuthRequest(t, client, http.MethodPost, slosURL, tokAdmin, orgA.ID.String(), map[string]any{
		"service_id":     svcA.ID.String(),
		"name":           "checkout-incident-free-30d",
		"sli_type":       slo.SLIIncidentFreeTime,
		"target_percent": 99.9,
		"window_days":    30,
	})
	createBytes, _ := io.ReadAll(createResp.Body)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /slos expected 201, got %d: %s", createResp.StatusCode, string(createBytes))
	}
	var createdSLO slo.Definition
	_ = json.Unmarshal(createBytes, &createdSLO)

	compResp := doAuthRequest(t, client, http.MethodGet, slosURL+"/"+createdSLO.ID.String()+"/compliance", tokResp, orgA.ID.String(), nil)
	compBytes, _ := io.ReadAll(compResp.Body)
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /slos/{id}/compliance expected 200, got %d", compResp.StatusCode)
	}
	var comp slo.ComplianceReport
	_ = json.Unmarshal(compBytes, &comp)
	if comp.DataStatus != slo.DataStatusOK || comp.OutageMinutes == nil || math.Abs(*comp.OutageMinutes-10.0) > 0.05 {
		t.Fatalf("expected 10m outage excluding informational incident, got %+v", comp)
	}

	// 3. Analytics reliability report computes exact MTTA (120s) and MTTR (540s average across 2m..15m => mean(600,900)=750s)
	relResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/analytics/reliability?window_days=30", tokResp, orgA.ID.String(), nil)
	relBytes, _ := io.ReadAll(relResp.Body)
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /analytics/reliability expected 200, got %d", relResp.StatusCode)
	}
	var rel analytics.ReliabilityReport
	_ = json.Unmarshal(relBytes, &rel)
	if rel.Lifecycle.TotalIncidents != 2 || rel.Lifecycle.MTTASeconds == nil || math.Abs(*rel.Lifecycle.MTTASeconds-120.0) > 1.0 {
		t.Fatalf("expected MTTA=120s over 2 incidents, got %+v", rel.Lifecycle)
	}
	if rel.Lifecycle.MTTRSeconds == nil || math.Abs(*rel.Lifecycle.MTTRSeconds-750.0) > 1.0 {
		t.Fatalf("expected MTTR=750s (mean of 600s and 900s), got %v", rel.Lifecycle.MTTRSeconds)
	}
	if len(rel.SLOCompliance) != 1 || len(rel.DailyTrend) == 0 {
		t.Fatalf("expected 1 SLO compliance and daily trend entry, got %+v", rel)
	}
}
