//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func TestEvidenceCollectionPersistenceTenantScopeAndPartialFailures(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	orgA, _ := orgsRepo.CreateOrganization(ctx, "ev-org-a", "Evidence Org A")
	orgB, _ := orgsRepo.CreateOrganization(ctx, "ev-org-b", "Evidence Org B")
	respA, _ := orgsRepo.CreateUser(ctx, "ev-resp@example.com", "Ev Responder", nil)
	viewA, _ := orgsRepo.CreateUser(ctx, "ev-view@example.com", "Ev Viewer", nil)
	adminB, _ := orgsRepo.CreateUser(ctx, "ev-orgb@example.com", "Ev OrgB Admin", nil)
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewA.ID, organizations.RoleViewer, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, adminB.ID, organizations.RoleAdmin, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}
	svcB, err := svcRepo.CreateService(ctx, orgB.ID, services.CreateServiceParams{
		Slug: "orders-service", Name: "Orders Service", Environment: "demo", Tier: "high",
	})
	if err != nil {
		t.Fatalf("create svcB: %v", err)
	}

	var incA incidents.Incident
	if err := openTxCreateIncident(ctx, pool, incRepo, orgA.ID, svcA.ID, "Checkout 5xx elevated", "critical", time.Now().UTC().Add(-10*time.Minute), &incA); err != nil {
		t.Fatalf("create incA: %v", err)
	}

	// Mock healthy Prometheus, Loki, and Tempo backends.
	traceID := "0af7651916cd43dd8448eb211c80319c"
	now := time.Now().UTC()
	promOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "matrix",
				"result": []map[string]any{{
					"metric": map[string]string{"service_name": "checkout-api"},
					"values": [][]any{{float64(now.Add(-2 * time.Minute).Unix()), "0.14"}, {float64(now.Unix()), "0.18"}},
				}},
			},
		})
	}))
	defer promOK.Close()

	lokiOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "streams",
				"result": []map[string]any{{
					"stream": map[string]string{"service_name": "checkout-api", "deployment_environment_name": "demo"},
					"values": [][]string{
						{fmt.Sprintf("%d", now.UnixNano()), `{"msg":"500 downstream failure token=loki-integration-secret","trace_id":"` + traceID + `"}`},
					},
				}},
			},
		})
	}))
	defer lokiOK.Close()

	tempoOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/search" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"traces": []map[string]any{{
					"traceID": traceID, "rootServiceName": "checkout-api", "rootTraceName": "POST /checkout",
					"startTimeUnixNano": fmt.Sprintf("%d", now.Add(-time.Minute).UnixNano()), "durationMs": 310,
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"batches": []map[string]any{{
				"resource": map[string]any{"attributes": []map[string]any{{"key": "service.name", "value": map[string]any{"stringValue": "checkout-api"}}}},
				"scopeSpans": []map[string]any{{
					"spans": []map[string]any{{
						"spanId": "0000000000000001", "name": "POST /checkout",
						"startTimeUnixNano": "1000000000", "endTimeUnixNano": "1310000000",
						"status":     map[string]any{"code": "STATUS_CODE_ERROR", "message": "upstream 500"},
						"attributes": []map[string]any{{"key": "secret_header", "value": map[string]any{"stringValue": "tempo-secret-val"}}},
					}},
				}},
			}},
		})
	}))
	defer tempoOK.Close()

	loadCfg := func(promURL, lokiURL, tempoURL string) config.Config {
		c, err := config.LoadFromEnv(func(k string) string {
			switch k {
			case "INCIDENTIQ_ENV":
				return config.EnvTest
			case "LOCAL_DEV_AUTH_ENABLED":
				return "true"
			case "LOCAL_DEV_AUTH_SECRET":
				return "local-dev-auth-signing-secret-cp12"
			case "WEBHOOK_SHARED_SECRET":
				return "webhook-secret-cp12-testing-1234"
			case "PROMETHEUS_URL":
				return promURL
			case "LOKI_URL":
				return lokiURL
			case "TEMPO_URL":
				return tempoURL
			case "EVIDENCE_QUERY_TIMEOUT":
				return "150ms"
			case "EVIDENCE_MAX_TIME_RANGE":
				return "2h"
			case "EVIDENCE_MAX_RESULTS":
				return "25"
			default:
				return ""
			}
		})
		if err != nil {
			t.Fatalf("load config: %v", err)
		}
		return c
	}

	cfg := loadCfg(promOK.URL, lokiOK.URL, tempoOK.URL)
	authn, _ := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	devAuth := authn.(*auth.LocalDevAuthenticator)

	srv := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfg, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srv.Close()
	client := srv.Client()

	tokResp, _ := devAuth.IssueToken("sub-ev-resp", "ev-resp@example.com", "Ev Responder", time.Hour)
	tokView, _ := devAuth.IssueToken("sub-ev-view", "ev-view@example.com", "Ev Viewer", time.Hour)
	tokOrgB, _ := devAuth.IssueToken("sub-ev-orgb", "ev-orgb@example.com", "Ev OrgB Admin", time.Hour)

	evURL := srv.URL + "/api/v1/incidents/" + incA.ID.String() + "/evidence"

	// 1. Auth/RBAC & cross-tenant bounds.
	if r := doAuthRequest(t, client, http.MethodGet, evURL, "", orgA.ID.String(), nil); r.StatusCode != http.StatusUnauthorized {
		_ = r.Body.Close()
		t.Fatalf("unauthenticated GET /evidence expected 401, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodPost, evURL, tokView, orgA.ID.String(), map[string]any{}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer POST /evidence expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, evURL, tokOrgB, orgB.ID.String(), nil); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("cross-tenant GET /evidence expected 404, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodPost, evURL, tokResp, orgA.ID.String(), map[string]any{"service_id": svcB.ID.String()}); r.StatusCode != http.StatusNotFound {
		_ = r.Body.Close()
		t.Fatalf("foreign service_id POST /evidence expected 404, got %d", r.StatusCode)
	}

	// Oversized window (> 2h) and unsupported template rejected with 400.
	if r := doAuthRequest(t, client, http.MethodPost, evURL, tokResp, orgA.ID.String(), map[string]any{
		"start": now.Add(-5 * time.Hour).Format(time.RFC3339),
		"end":   now.Format(time.RFC3339),
	}); r.StatusCode != http.StatusBadRequest {
		_ = r.Body.Close()
		t.Fatalf("oversized evidence window expected 400, got %d", r.StatusCode)
	}

	// 2. Full healthy evidence collection persists metrics, redacted logs, and traces + provenance.
	rCol := doAuthRequest(t, client, http.MethodPost, evURL, tokResp, orgA.ID.String(), map[string]any{
		"start": now.Add(-20 * time.Minute).Format(time.RFC3339),
		"end":   now.Format(time.RFC3339),
	})
	defer func() { _ = rCol.Body.Close() }()
	rawCol, _ := io.ReadAll(rCol.Body)
	if rCol.StatusCode != http.StatusOK {
		t.Fatalf("POST /evidence expected 200, got %d body=%s", rCol.StatusCode, string(rawCol))
	}
	var colRes evidence.CollectResult
	if err := json.Unmarshal(rawCol, &colRes); err != nil {
		t.Fatalf("decode CollectResult: %v", err)
	}
	if colRes.Status != evidence.StatusOK || len(colRes.Items) < 5 {
		t.Fatalf("expected status=ok and >=5 evidence items (3 prom + 1 loki + 2 tempo), got status=%s items=%d", colRes.Status, len(colRes.Items))
	}
	if strings.Contains(string(rawCol), "loki-integration-secret") || strings.Contains(string(rawCol), "tempo-secret-val") {
		t.Fatalf("secret leaked in evidence response: %s", string(rawCol))
	}
	for _, it := range colRes.Items {
		if it.QuerySummary == "" || it.SourceRef == "" || it.QueryWindowStart.IsZero() || it.QueryWindowEnd.IsZero() {
			t.Fatalf("evidence item missing provenance/window: %+v", it)
		}
	}

	// Viewer GET reads persisted evidence items cleanly.
	rRead := doAuthRequest(t, client, http.MethodGet, evURL, tokView, orgA.ID.String(), nil)
	defer func() { _ = rRead.Body.Close() }()
	var listResp struct {
		Items []evidence.EvidenceItem `json:"items"`
	}
	_ = json.NewDecoder(rRead.Body).Decode(&listResp)
	if rRead.StatusCode != http.StatusOK || len(listResp.Items) != len(colRes.Items) {
		t.Fatalf("viewer GET persisted evidence mismatch: code=%d got=%d want=%d", rRead.StatusCode, len(listResp.Items), len(colRes.Items))
	}

	// 3. Partial failure & timeout resilience: Loki returns 503 and Tempo sleeps past 150ms timeout.
	lokiFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer lokiFail.Close()
	tempoTimeout := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(350 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer tempoTimeout.Close()

	cfgPartial := loadCfg(promOK.URL, lokiFail.URL, tempoTimeout.URL)
	srvPartial := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfgPartial, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srvPartial.Close()

	rPartial := doAuthRequest(t, srvPartial.Client(), http.MethodPost, srvPartial.URL+"/api/v1/incidents/"+incA.ID.String()+"/evidence", tokResp, orgA.ID.String(), map[string]any{
		"start":            now.Add(-20 * time.Minute).Format(time.RFC3339),
		"end":              now.Format(time.RFC3339),
		"metric_templates": []string{evidence.MetricErrorRate},
	})
	defer func() { _ = rPartial.Body.Close() }()
	if rPartial.StatusCode != http.StatusOK {
		t.Fatalf("partial telemetry failure should return 200 with partial status, got %d", rPartial.StatusCode)
	}
	var partialRes evidence.CollectResult
	_ = json.NewDecoder(rPartial.Body).Decode(&partialRes)
	if partialRes.Status != evidence.StatusPartial {
		t.Fatalf("expected status=partial, got %q (%+v)", partialRes.Status, partialRes.Backends)
	}
	if partialRes.Backends[evidence.SourcePrometheus].Status != evidence.StatusOK ||
		partialRes.Backends[evidence.SourceLoki].Status != evidence.StatusUnavailable ||
		partialRes.Backends[evidence.SourceTempo].Status != evidence.StatusUnavailable {
		t.Fatalf("unexpected backend status breakdown: %+v", partialRes.Backends)
	}

	// Incident handling remains completely intact despite telemetry outages.
	rInc := doAuthRequest(t, srvPartial.Client(), http.MethodGet, srvPartial.URL+"/api/v1/incidents/"+incA.ID.String(), tokView, orgA.ID.String(), nil)
	_ = rInc.Body.Close()
	if rInc.StatusCode != http.StatusOK {
		t.Fatalf("expected incident GET 200 after partial telemetry failure, got %d", rInc.StatusCode)
	}

	audits, err := auditRepo.ListByOrganization(ctx, orgA.ID, 50, 0)
	if err != nil || len(audits) < 2 {
		t.Fatalf("expected evidence collection audit records, got %d err=%v", len(audits), err)
	}
}
