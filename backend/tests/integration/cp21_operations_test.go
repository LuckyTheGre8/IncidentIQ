//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
)

func TestSuppressionInhibitionTemplatesAndCollaborationIntegration(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	orgA, err := orgsRepo.CreateOrganization(ctx, "cp21-org-a", "CP21 Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "cp21-org-b", "CP21 Org B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	adminA, _ := orgsRepo.CreateUser(ctx, "cp21-admin@example.com", "CP21 Admin", nil)
	respA, _ := orgsRepo.CreateUser(ctx, "cp21-resp@example.com", "CP21 Responder", nil)
	viewerA, _ := orgsRepo.CreateUser(ctx, "cp21-view@example.com", "CP21 Viewer", nil)
	adminB, _ := orgsRepo.CreateUser(ctx, "cp21-orgb@example.com", "CP21 OrgB Admin", nil)

	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, adminA.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewerA.ID, organizations.RoleViewer, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, adminB.ID, organizations.RoleAdmin, "active")

	checkoutSvc, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "high",
	})
	if err != nil {
		t.Fatalf("create checkoutSvc: %v", err)
	}

	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-cp21-local-dev-secret-32c"
		case "WEBHOOK_SHARED_SECRET":
			return "integration-cp21-webhook-secret-32c"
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

	tokAdminA, _ := devAuth.IssueToken("sub-cp21-admin", "cp21-admin@example.com", "CP21 Admin", time.Hour)
	tokRespA, _ := devAuth.IssueToken("sub-cp21-resp", "cp21-resp@example.com", "CP21 Responder", time.Hour)
	tokViewA, _ := devAuth.IssueToken("sub-cp21-view", "cp21-view@example.com", "CP21 Viewer", time.Hour)
	tokAdminB, _ := devAuth.IssueToken("sub-cp21-orgb", "cp21-orgb@example.com", "CP21 OrgB Admin", time.Hour)

	now := time.Now().UTC()
	mwURL := srv.URL + "/api/v1/alerts/maintenance-windows"

	// 1. Maintenance window RBAC + 14-day max duration bound.
	if r := doAuthRequest(t, client, http.MethodPost, mwURL, tokRespA, orgA.ID.String(), map[string]any{
		"name":      "resp-denied",
		"starts_at": now.Add(-5 * time.Minute).Format(time.RFC3339),
		"ends_at":   now.Add(15 * time.Minute).Format(time.RFC3339),
	}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST maintenance-windows expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodPost, mwURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":      "too-long-window",
		"starts_at": now.Format(time.RFC3339),
		"ends_at":   now.Add(15 * 24 * time.Hour).Format(time.RFC3339),
	}); r.StatusCode != http.StatusBadRequest {
		_ = r.Body.Close()
		t.Fatalf("over-14-day maintenance-window expected 400, got %d", r.StatusCode)
	}

	mwResp := doAuthRequest(t, client, http.MethodPost, mwURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":                    "checkout-deploy-window",
		"reason":                  "Planned schema rollout",
		"service_id":              checkoutSvc.ID.String(),
		"environment":             "demo",
		"match_labels":            map[string]string{"service_name": "checkout-api"},
		"starts_at":               now.Add(-5 * time.Minute).Format(time.RFC3339),
		"ends_at":                 now.Add(10 * time.Minute).Format(time.RFC3339),
		"allow_critical_override": false,
		"allow_security_override": false,
	})
	_ = mwResp.Body.Close()
	if mwResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin POST maintenance-window expected 201, got %d", mwResp.StatusCode)
	}

	// Build worker pipeline with SuppressionService + GroupingService.
	suppressionSvc := alerts.NewSuppressionService(pool, auditRepo)
	groupingSvc := incidents.NewGroupingService(pool, incRepo, auditRepo, incidents.DefaultGroupingConfig(), logger)
	ingestion := alerts.NewIngestionService(pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertSinkFunc(func(ctx context.Context, ev alerts.AlertEvent) error {
		_, gErr := groupingSvc.AssociateAlertSignal(ctx, incidents.AlertSignal{
			AlertEventID:    ev.ID,
			OrganizationID:  ev.OrganizationID,
			ServiceID:       ev.ServiceID,
			Fingerprint:     ev.Fingerprint,
			Status:          ev.Status,
			Severity:        ev.Severity,
			Title:           ev.Title,
			Labels:          ev.Labels,
			Annotations:     ev.Annotations,
			SourceTimestamp: ev.SourceTimestamp,
		})
		return gErr
	}), logger)
	processor.SetSuppressionService(suppressionSvc)

	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{
		WorkerID:       "cp21-worker",
		BatchSize:      10,
		PollInterval:   10 * time.Millisecond,
		LeaseDuration:  2 * time.Second,
		JobTimeout:     5 * time.Second,
		RetryBaseDelay: 10 * time.Millisecond,
		RetryMaxDelay:  20 * time.Millisecond,
	}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)

	ingestAlert := func(alertname, severity, fp string, at time.Time, extraLabels map[string]string) {
		t.Helper()
		labels := map[string]string{
			"alertname":                   alertname,
			"service_name":                "checkout-api",
			"deployment_environment_name": "demo",
			"severity":                    severity,
		}
		for k, v := range extraLabels {
			labels[k] = v
		}
		payload := alerts.AlertmanagerWebhookPayload{
			Version: "4",
			Status:  "firing",
			Alerts: []alerts.AlertmanagerAlert{{
				Status:      "firing",
				Labels:      labels,
				Annotations: map[string]string{"summary": alertname},
				StartsAt:    at.UTC(),
				Fingerprint: fp,
			}},
		}
		if _, iErr := ingestion.IngestAlertmanagerWebhook(ctx, alerts.WebhookTarget{OrganizationID: orgA.ID}, payload, "req-"+fp); iErr != nil {
			t.Fatalf("ingest %s: %v", fp, iErr)
		}
		if _, wErr := worker.ProcessOnce(ctx); wErr != nil {
			t.Fatalf("ProcessOnce %s: %v", fp, wErr)
		}
	}

	// Medium alert during window -> suppressed, zero incidents created.
	ingestAlert("HighLatency", "medium", "fp-cp21-suppressed", now, nil)
	incList, err := incRepo.ListIncidents(ctx, orgA.ID, 20, 0)
	if err != nil || len(incList) != 0 {
		t.Fatalf("expected medium alert to be suppressed with 0 incidents, got %d err=%v", len(incList), err)
	}

	// Critical alert AND security alert during window WITHOUT override -> NOT suppressed, both open incidents!
	ingestAlert("CheckoutCrashLoop", "critical", "fp-cp21-critical", now.Add(time.Second), nil)
	ingestAlert("AuthBypassAttempt", "medium", "fp-cp21-security", now.Add(2*time.Second), map[string]string{"category": "security"})
	incList, err = incRepo.ListIncidents(ctx, orgA.ID, 20, 0)
	if err != nil || len(incList) != 2 {
		t.Fatalf("expected critical & security alerts to bypass maintenance suppression (2 incidents), got %d err=%v", len(incList), err)
	}

	// Post-window medium alert creates its own incident.
	ingestAlert("PostWindowLatency", "medium", "fp-cp21-postwindow", now.Add(20*time.Minute), nil)
	incList, err = incRepo.ListIncidents(ctx, orgA.ID, 20, 0)
	if err != nil || len(incList) != 3 {
		t.Fatalf("expected post-window alert to create incident (3 total), got %d err=%v", len(incList), err)
	}

	// 2. Alert inhibition rule & noise analytics.
	inhibURL := srv.URL + "/api/v1/alerts/inhibitions"
	if r := doAuthRequest(t, client, http.MethodPost, inhibURL, tokRespA, orgA.ID.String(), map[string]any{
		"name":                "deny-resp",
		"source_match_labels": map[string]string{"alertname": "ServiceUnavailable"},
		"target_match_labels": map[string]string{"alertname": "SlowDependency"},
		"equal_labels":        []string{"service_name"},
	}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST inhibitions expected 403, got %d", r.StatusCode)
	}
	inhibResp := doAuthRequest(t, client, http.MethodPost, inhibURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":                "inhibit-slow-on-down",
		"source_match_labels": map[string]string{"alertname": "ServiceUnavailable"},
		"target_match_labels": map[string]string{"alertname": "SlowDependency"},
		"equal_labels":        []string{"service_name"},
	})
	_ = inhibResp.Body.Close()
	if inhibResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin POST inhibitions expected 201, got %d", inhibResp.StatusCode)
	}

	// Emit source ServiceUnavailable (creates incident 4), then target SlowDependency (inhibited -> still 4).
	ingestAlert("ServiceUnavailable", "high", "fp-cp21-source-down", now.Add(21*time.Minute), nil)
	ingestAlert("SlowDependency", "medium", "fp-cp21-inhibited-target", now.Add(22*time.Minute), nil)
	incList, err = incRepo.ListIncidents(ctx, orgA.ID, 20, 0)
	if err != nil || len(incList) != 4 {
		t.Fatalf("expected inhibited target alert not to create a 5th incident, got %d err=%v", len(incList), err)
	}

	noiseResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/alerts/noise", tokViewA, orgA.ID.String(), nil)
	noiseBytes, _ := io.ReadAll(noiseResp.Body)
	_ = noiseResp.Body.Close()
	if noiseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /alerts/noise expected 200, got %d: %s", noiseResp.StatusCode, string(noiseBytes))
	}
	var noise alerts.NoiseAnalytics
	if err := json.Unmarshal(noiseBytes, &noise); err != nil {
		t.Fatalf("decode noise analytics: %v", err)
	}
	if noise.SuppressedByMaintenance != 1 || noise.SuppressedByInhibition != 1 || noise.SuppressedTotal != 2 {
		t.Fatalf("unexpected noise suppression breakdown: %+v", noise)
	}

	// Verify audit trail recorded alert.suppressed entries.
	var supAuditCount int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events WHERE organization_id = $1 AND action = 'alert.suppressed'
	`, orgA.ID).Scan(&supAuditCount); err != nil || supAuditCount != 2 {
		t.Fatalf("expected 2 alert.suppressed audit rows, got %d err=%v", supAuditCount, err)
	}

	// 3. Incident templates & validated runbook URLs.
	tplURL := srv.URL + "/api/v1/incidents/templates"
	if r := doAuthRequest(t, client, http.MethodPost, tplURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":             "unsafe-runbook",
		"default_severity": "high",
		"runbook_links":    []map[string]string{{"title": "XSS", "url": "javascript:alert(1)"}},
	}); r.StatusCode != http.StatusBadRequest {
		_ = r.Body.Close()
		t.Fatalf("non-http runbook URL expected 400, got %d", r.StatusCode)
	}

	tplResp := doAuthRequest(t, client, http.MethodPost, tplURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":                 "db-failover",
		"description":          "Database primary promotion checklist",
		"default_severity":     "high",
		"default_title_prefix": "[DB]",
		"checklist":            []string{"Verify replication lag", "Confirm connection pool drain"},
		"runbook_links":        []map[string]string{{"title": "Postgres Failover", "url": "https://runbooks.example.com/pg-failover"}},
	})
	tplBytes, _ := io.ReadAll(tplResp.Body)
	_ = tplResp.Body.Close()
	if tplResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /incidents/templates expected 201, got %d: %s", tplResp.StatusCode, string(tplBytes))
	}
	var tpl incidents.IncidentTemplate
	_ = json.Unmarshal(tplBytes, &tpl)

	fromTplResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/from-template", tokRespA, orgA.ID.String(), map[string]any{
		"template_id": tpl.ID.String(),
		"service_id":  checkoutSvc.ID.String(),
		"title":       "Primary unavailable",
	})
	fromTplBytes, _ := io.ReadAll(fromTplResp.Body)
	_ = fromTplResp.Body.Close()
	if fromTplResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /incidents/from-template expected 201, got %d: %s", fromTplResp.StatusCode, string(fromTplBytes))
	}
	var tplInc incidents.Incident
	_ = json.Unmarshal(fromTplBytes, &tplInc)
	if tplInc.Title != "[DB] Primary unavailable" || tplInc.Severity != "high" {
		t.Fatalf("unexpected template-created incident: %+v", tplInc)
	}

	// 4. Responder action items + RBAC + cross-tenant protection.
	itemsURL := srv.URL + "/api/v1/incidents/" + tplInc.ID.String() + "/action-items"
	if r := doAuthRequest(t, client, http.MethodPost, itemsURL, tokViewA, orgA.ID.String(), map[string]any{
		"title": "Viewer forbidden",
	}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer POST action-items expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, itemsURL, tokAdminB, orgB.ID.String(), nil); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant GET action-items expected 404, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodPost, itemsURL, tokRespA, orgA.ID.String(), map[string]any{
		"title":            "Cross-tenant assignee rejected",
		"assignee_user_id": adminB.ID.String(),
	}); r.StatusCode != http.StatusBadRequest {
		_ = r.Body.Close()
		t.Fatalf("foreign assignee POST action-items expected 400, got %d", r.StatusCode)
	}

	createItemResp := doAuthRequest(t, client, http.MethodPost, itemsURL, tokRespA, orgA.ID.String(), map[string]any{
		"title":            "Verify read replica promotion",
		"description":      "Check pg_stat_replication after switch",
		"priority":         "p1",
		"assignee_user_id": adminA.ID.String(),
	})
	itemBytes, _ := io.ReadAll(createItemResp.Body)
	_ = createItemResp.Body.Close()
	if createItemResp.StatusCode != http.StatusCreated {
		t.Fatalf("responder POST action-items expected 201, got %d: %s", createItemResp.StatusCode, string(itemBytes))
	}
	var createdItem incidents.ActionItem
	_ = json.Unmarshal(itemBytes, &createdItem)
	if createdItem.ID == uuid.Nil || createdItem.Status != "open" || createdItem.Priority != "p1" {
		t.Fatalf("unexpected created action item: %+v", createdItem)
	}

	patchResp := doAuthRequest(t, client, http.MethodPatch, itemsURL+"/"+createdItem.ID.String(), tokRespA, orgA.ID.String(), map[string]any{
		"status": "done",
	})
	patchBytes, _ := io.ReadAll(patchResp.Body)
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH action-item expected 200, got %d: %s", patchResp.StatusCode, string(patchBytes))
	}
	var updatedItem incidents.ActionItem
	_ = json.Unmarshal(patchBytes, &updatedItem)
	if updatedItem.Status != "done" {
		t.Fatalf("expected action item status done, got %q", updatedItem.Status)
	}

	var actionAuditCount int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events WHERE organization_id = $1 AND action IN ('incident.action_item.created', 'incident.action_item.updated')
	`, orgA.ID).Scan(&actionAuditCount); err != nil || actionAuditCount != 2 {
		t.Fatalf("expected 2 action item audit events, got %d err=%v", actionAuditCount, err)
	}
}
