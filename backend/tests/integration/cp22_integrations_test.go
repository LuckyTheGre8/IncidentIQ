//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/integrations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/notifications"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func TestProviderPortabilityDiagnosticsAndConnectionTestsIntegration(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	orgA, _ := orgsRepo.CreateOrganization(ctx, "cp22-org-a", "CP22 Org A")
	orgB, _ := orgsRepo.CreateOrganization(ctx, "cp22-org-b", "CP22 Org B")
	adminA, _ := orgsRepo.CreateUser(ctx, "cp22-admin@example.com", "CP22 Admin", nil)
	respA, _ := orgsRepo.CreateUser(ctx, "cp22-resp@example.com", "CP22 Responder", nil)
	adminB, _ := orgsRepo.CreateUser(ctx, "cp22-orgb@example.com", "CP22 OrgB Admin", nil)

	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, adminA.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, adminB.ID, organizations.RoleAdmin, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "high",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	// Mock external providers: AI engine, tenant Prometheus backend, signed webhook target.
	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/providers/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"provider":"mock","model":"mock-v1","status":"ok","reachable":true,"local_only":true,"detail":"ready"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aiSrv.Close()

	promToken := "prom-tenant-bearer-secret-9999"
	var promAuthSeen, promOrgHeaderSeen string
	var promQueryCount int
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		promAuthSeen = r.Header.Get("Authorization")
		promOrgHeaderSeen = r.Header.Get("X-Scope-OrgID")
		switch r.URL.Path {
		case "/-/ready":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Prometheus Server is Ready.\n"))
		case "/api/v1/query_range":
			promQueryCount++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer promSrv.Close()

	webhookSecret := "generic-webhook-signing-secret-1234"
	var webhookSigHeader string
	var webhookBody []byte
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookSigHeader = r.Header.Get(security.HeaderWebhookSignature)
		webhookBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-cp22-local-dev-secret-32c"
		case "WEBHOOK_SHARED_SECRET":
			return "integration-cp22-webhook-secret-32c"
		case "NOTIFICATION_SECRET_KEY":
			return "integration-cp22-notif-key-32-chars!"
		case "AI_ENGINE_URL":
			return aiSrv.URL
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

	tokAdminA, _ := devAuth.IssueToken("sub-cp22-admin", "cp22-admin@example.com", "CP22 Admin", time.Hour)
	tokRespA, _ := devAuth.IssueToken("sub-cp22-resp", "cp22-resp@example.com", "CP22 Responder", time.Hour)
	tokAdminB, _ := devAuth.IssueToken("sub-cp22-orgb", "cp22-orgb@example.com", "CP22 OrgB Admin", time.Hour)

	// 1. Permission protection across telemetry profiles & diagnostics.
	profilesURL := srv.URL + "/api/v1/telemetry/profiles"
	if r := doAuthRequest(t, client, http.MethodGet, profilesURL, tokRespA, orgA.ID.String(), nil); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder GET telemetry/profiles expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/integrations/diagnostics", tokRespA, orgA.ID.String(), nil); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder GET diagnostics expected 403, got %d", r.StatusCode)
	}

	// 2. Register tenant Prometheus connection profile with encrypted/masked secret & custom header.
	profResp := doAuthRequest(t, client, http.MethodPost, profilesURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":           "tenant-prom-primary",
		"backend_type":   "prometheus",
		"base_url":       promSrv.URL,
		"auth_type":      "bearer",
		"secret":         promToken,
		"custom_headers": map[string]string{"X-Scope-OrgID": "tenant-alpha"},
		"timeout_ms":     3000,
		"max_results":    25,
		"is_default":     true,
	})
	profBytes, _ := io.ReadAll(profResp.Body)
	_ = profResp.Body.Close()
	if profResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST telemetry/profiles expected 201, got %d: %s", profResp.StatusCode, string(profBytes))
	}
	if strings.Contains(string(profBytes), promToken) {
		t.Fatalf("plaintext secret leaked in telemetry profile response: %s", string(profBytes))
	}
	var createdProf evidence.ConnectionProfile
	_ = json.Unmarshal(profBytes, &createdProf)
	if createdProf.SecretMasked != "****9999" {
		t.Fatalf("expected masked secret ****9999, got %q", createdProf.SecretMasked)
	}

	// Test profile connectivity as adminA (and cross-tenant blocked for orgB).
	testProfURL := srv.URL + "/api/v1/integrations/test/telemetry/" + createdProf.ID.String()
	if r := doAuthRequest(t, client, http.MethodPost, testProfURL, tokAdminB, orgB.ID.String(), nil); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant telemetry connection test expected 404, got %d", r.StatusCode)
	}
	testProfResp := doAuthRequest(t, client, http.MethodPost, testProfURL, tokAdminA, orgA.ID.String(), nil)
	testProfBytes, _ := io.ReadAll(testProfResp.Body)
	_ = testProfResp.Body.Close()
	if testProfResp.StatusCode != http.StatusOK {
		t.Fatalf("telemetry connection test expected 200, got %d: %s", testProfResp.StatusCode, string(testProfBytes))
	}
	var profTestRes integrations.ConnectionTestResult
	_ = json.Unmarshal(testProfBytes, &profTestRes)
	if !profTestRes.Success || promAuthSeen != "Bearer "+promToken || promOrgHeaderSeen != "tenant-alpha" {
		t.Fatalf("unexpected telemetry test result or missing auth/headers: res=%+v auth=%q org=%q", profTestRes, promAuthSeen, promOrgHeaderSeen)
	}

	// Verify CollectIncidentEvidence automatically uses tenant Prometheus profile without changing env defaults.
	now := time.Now().UTC()
	tx, _ := pool.Begin(ctx)
	inc, err := incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
		ServiceID: &svcA.ID, Title: "Profile telemetry test", Severity: incidents.SeverityMedium, OpenedAt: now.Add(-5 * time.Minute),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create inc: %v", err)
	}
	_ = tx.Commit(ctx)

	evCollectResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+inc.ID.String()+"/evidence", tokRespA, orgA.ID.String(), map[string]any{
		"metric_templates": []string{"error_rate"},
	})
	_ = evCollectResp.Body.Close()
	if evCollectResp.StatusCode != http.StatusOK || promQueryCount == 0 {
		t.Fatalf("expected evidence collection via tenant profile (promQueryCount=%d), got status=%d", promQueryCount, evCollectResp.StatusCode)
	}

	// 3. Register generic signed webhook destination and test connectivity.
	destURL := srv.URL + "/api/v1/notifications/destinations"
	destResp := doAuthRequest(t, client, http.MethodPost, destURL, tokAdminA, orgA.ID.String(), map[string]any{
		"name":          "automation-signed-hook",
		"channel":       "webhook",
		"target_config": map[string]string{"url": webhookSrv.URL},
		"secret":        webhookSecret,
	})
	destBytes, _ := io.ReadAll(destResp.Body)
	_ = destResp.Body.Close()
	if destResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST webhook destination expected 201, got %d: %s", destResp.StatusCode, string(destBytes))
	}
	if strings.Contains(string(destBytes), webhookSecret) {
		t.Fatalf("signing secret leaked in destination response: %s", string(destBytes))
	}
	var createdDest notifications.Destination
	_ = json.Unmarshal(destBytes, &createdDest)

	testDestResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/integrations/test/notifications/"+createdDest.ID.String(), tokAdminA, orgA.ID.String(), nil)
	testDestBytes, _ := io.ReadAll(testDestResp.Body)
	_ = testDestResp.Body.Close()
	if testDestResp.StatusCode != http.StatusOK {
		t.Fatalf("notification connection test expected 200, got %d: %s", testDestResp.StatusCode, string(testDestBytes))
	}
	var hookTestRes integrations.ConnectionTestResult
	_ = json.Unmarshal(testDestBytes, &hookTestRes)
	if !hookTestRes.Success || !strings.HasPrefix(webhookSigHeader, "sha256=") || len(webhookBody) == 0 {
		t.Fatalf("unexpected webhook test outcome: res=%+v sig=%q", hookTestRes, webhookSigHeader)
	}

	// 4. Integration diagnostics summary (masked secrets, local_only=true, webhook channel present).
	diagResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/integrations/diagnostics", tokAdminA, orgA.ID.String(), nil)
	diagBytes, _ := io.ReadAll(diagResp.Body)
	_ = diagResp.Body.Close()
	if diagResp.StatusCode != http.StatusOK {
		t.Fatalf("GET diagnostics expected 200, got %d: %s", diagResp.StatusCode, string(diagBytes))
	}
	if strings.Contains(string(diagBytes), promToken) || strings.Contains(string(diagBytes), webhookSecret) {
		t.Fatalf("secrets leaked in diagnostics payload: %s", string(diagBytes))
	}
	var diag integrations.DiagnosticsReport
	_ = json.Unmarshal(diagBytes, &diag)
	if !diag.AI.Health.Reachable || !diag.AI.Health.LocalOnly || len(diag.Telemetry.TenantProfiles) != 1 || diag.Notifications.DestinationCount != 1 {
		t.Fatalf("unexpected diagnostics summary: %+v", diag)
	}

	// 5. Connection-test rate limiter blocks bursts (>3 rapid test requests -> 429).
	got429 := false
	for i := 0; i < 6; i++ {
		r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/integrations/test/ai", tokAdminA, orgA.ID.String(), nil)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected dedicated connection-test rate limiter to return HTTP 429 on rapid burst")
	}

	// 6. Audit trail contains integration.connection_tested events.
	var auditCount int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events WHERE organization_id = $1 AND action = 'integration.connection_tested'
	`, orgA.ID).Scan(&auditCount); err != nil || auditCount < 2 {
		t.Fatalf("expected >=2 integration.connection_tested audit rows, got %d err=%v", auditCount, err)
	}
}
