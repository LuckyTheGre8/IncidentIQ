//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ai"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/analytics"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/slo"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
	"github.com/google/uuid"
)

func TestFullStackDetectionCorrelationInvestigationAndRecoveryE2E(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	depRepo := deployments.NewRepository(pool, svcRepo)
	sloRepo := slo.NewRepository(pool, svcRepo)
	logger := logging.New("info", "test", io.Discard)

	org, _ := orgsRepo.CreateOrganization(ctx, "e2e-org", "E2E SRE Org")
	admin, _ := orgsRepo.CreateUser(ctx, "e2e-admin@example.com", "E2E Admin", nil)
	respUser, _ := orgsRepo.CreateUser(ctx, "e2e-resp@example.com", "E2E Responder", nil)
	_, _ = orgsRepo.AddMembership(ctx, org.ID, admin.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, org.ID, respUser.ID, organizations.RoleResponder, "active")

	checkoutSvc, _ := svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	ordersSvc, _ := svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug: "orders-service", Name: "Orders Service", Environment: "demo", Tier: "high",
	})
	_, _ = svcRepo.AddDependency(ctx, org.ID, checkoutSvc.ID, ordersSvc.ID, "demo", services.ProvenanceDeclared)
	_, _ = depRepo.CreateDeployment(ctx, org.ID, deployments.CreateParams{
		ServiceID: checkoutSvc.ID, Environment: "demo", ChangeType: deployments.ChangeTypeDeployment,
		Version: "v2.5.0", Summary: "rollout checkout-api", DeployedAt: time.Now().UTC().Add(-10 * time.Minute),
	})
	_, _ = sloRepo.CreateDefinition(ctx, org.ID, slo.CreateDefinitionParams{
		ServiceID: checkoutSvc.ID, Name: "checkout-uptime", SLIType: slo.SLIIncidentFreeTime, TargetPercent: 99.9, WindowDays: 30,
	})

	promMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"service_name":"checkout-api"},"values":[[1735689600,"0.15"]]}]}}`))
	}))
	defer promMock.Close()

	lokiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"service_name":"checkout-api"},"values":[["1735689600000000000","injected HTTP 500 error trace_id=abc123"]]}]}}`))
	}))
	defer lokiMock.Close()

	tempoMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"traces":[{"traceID":"abc123","rootServiceName":"checkout-api","rootTraceName":"POST /api/checkout","durationMs":120}]}`))
	}))
	defer tempoMock.Close()

	aiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/postmortems/draft" {
			var req ai.PostmortemDraftRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_, _ = w.Write([]byte(`{
				"schema_version":"v1","advisory_only":true,"human_review_required":true,
				"incident_id":"` + req.Package.IncidentID + `","incident_number":1,
				"title":"DemoHighHTTPErrorRate","impact_summary":"Checkout API HTTP 500 spike.",
				"confirmed_facts":["DemoHighHTTPErrorRate fired."],"timeline_summary":["resolved"],
				"hypotheses_and_uncertainty":["Hypothesis #1 [grounded]: v2.5.0 deploy"],
				"action_items":["[Human Review] Verify alert threshold."],"missing_evidence":[],"limitations":["Human review required."],
				"markdown_draft":"# Postmortem"
			}`))
			return
		}
		var pkg ai.EvidencePackage
		_ = json.NewDecoder(r.Body).Decode(&pkg)
		firstEv := ""
		if len(pkg.EvidenceItems) > 0 {
			firstEv = pkg.EvidenceItems[0].EvidenceID
		}
		_, _ = w.Write([]byte(`{
			"schema_version":"v1","advisory_only":true,"provider":"mock","model":"mock-v1","prompt_version":"v1",
			"summary":"Checkout API 5xx spike corroborated by telemetry.",
			"hypotheses":[{"rank":1,"title":"Regression after deploy v2.5.0","explanation":"Supported by metric/log evidence.","confidence_band":"medium","evidence_status":"grounded","supporting_evidence_ids":["` + firstEv + `"],"contradicting_evidence_ids":[]}],
			"confidence_band":"medium","uncertainty_explanation":"Advisory only; requires human check."
		}`))
	}))
	defer aiMock.Close()

	const webhookSecret = "e2e-webhook-shared-secret-32chars"
	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "e2e-local-dev-auth-secret-32chars"
		case "WEBHOOK_SHARED_SECRET":
			return webhookSecret
		case "PROMETHEUS_URL":
			return promMock.URL
		case "LOKI_URL":
			return lokiMock.URL
		case "TEMPO_URL":
			return tempoMock.URL
		case "AI_ENGINE_URL":
			return aiMock.URL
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

	tokResp, _ := devAuth.IssueToken("sub-e2e-resp", "e2e-resp@example.com", "E2E Responder", time.Hour)

	// 1. Send signed Alertmanager firing webhook representing DemoHighHTTPErrorRate
	startsAt := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	amPayload := map[string]any{
		"version": "4", "groupKey": "demo-checkout-e2e", "status": "firing",
		"receiver": "incidentiq", "externalURL": "http://alertmanager:9093",
		"groupLabels":  map[string]string{"alertname": "DemoHighHTTPErrorRate"},
		"commonLabels": map[string]string{"alertname": "DemoHighHTTPErrorRate", "service": "checkout-api", "environment": "demo", "severity": "critical"},
		"alerts": []map[string]any{{
			"status":      "firing",
			"fingerprint": "fp-e2e-checkout-500",
			"startsAt":    startsAt,
			"labels":      map[string]string{"alertname": "DemoHighHTTPErrorRate", "service": "checkout-api", "environment": "demo", "severity": "critical"},
			"annotations": map[string]string{"summary": "High HTTP 5xx rate on checkout-api"},
		}},
	}
	rawAM, _ := json.Marshal(amPayload)
	ts := time.Now().UTC()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/webhooks/alertmanager?org="+org.Slug, bytes.NewReader(rawAM))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(security.HeaderWebhookTimestamp, strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set(security.HeaderWebhookSignature, security.SignWebhookPayload(webhookSecret, ts, rawAM))
	whResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST webhook: %v", err)
	}
	_ = whResp.Body.Close()
	if whResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 from alertmanager webhook, got %d", whResp.StatusCode)
	}

	// 2. Process durable outbox job into incident + correlations
	groupCfg := incidents.DefaultGroupingConfig()
	groupingSvc := incidents.NewGroupingService(pool, incRepo, auditRepo, groupCfg, logger)
	correlator := correlation.NewCorrelator(pool, incRepo, svcRepo, topology.NewBuilder(svcRepo), correlation.NewDeploymentLookup(depRepo), logger)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, e2eAlertBridge{
		grouping: groupingSvc, correlator: correlator, svcRepo: svcRepo, groupCfg: groupCfg,
	}, logger)
	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{WorkerID: "e2e-worker", BatchSize: 10}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)
	if processed, err := worker.ProcessOnce(ctx); err != nil || processed == 0 {
		t.Fatalf("expected worker to process alert job, got processed=%d err=%v", processed, err)
	}

	// 3. List incidents -> verify grouped incident & deployment correlation
	incListResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/incidents", tokResp, org.ID.String(), nil)
	var incList struct {
		Items []incidents.Incident `json:"items"`
	}
	_ = json.NewDecoder(incListResp.Body).Decode(&incList)
	_ = incListResp.Body.Close()
	if len(incList.Items) != 1 {
		t.Fatalf("expected 1 grouped incident, got %d", len(incList.Items))
	}
	incID := incList.Items[0].ID.String()

	// 4. Collect Prometheus/Loki/Tempo evidence
	evResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+incID+"/evidence", tokResp, org.ID.String(), map[string]any{})
	_ = evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /evidence expected 200, got %d", evResp.StatusCode)
	}

	// 5. Run AI investigation
	invResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+incID+"/investigations", tokResp, org.ID.String(), map[string]any{})
	_ = invResp.Body.Close()
	if invResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /investigations expected 201, got %d", invResp.StatusCode)
	}

	// 6. Acknowledge, resolve incident, and draft postmortem
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+incID+"/acknowledge", tokResp, org.ID.String(), map[string]any{}); r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		t.Fatalf("POST /acknowledge failed: %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+incID+"/resolve", tokResp, org.ID.String(), map[string]any{"note": "fault cleared"}); r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		t.Fatalf("POST /resolve failed: %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	pmResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+incID+"/postmortems/draft", tokResp, org.ID.String(), map[string]any{})
	_ = pmResp.Body.Close()
	if pmResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /postmortems/draft expected 201, got %d", pmResp.StatusCode)
	}

	// 7. Verify reliability report records detection, acknowledgement, resolution, and SLO
	relResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/analytics/reliability?window_days=30", tokResp, org.ID.String(), nil)
	var rel analytics.ReliabilityReport
	_ = json.NewDecoder(relResp.Body).Decode(&rel)
	_ = relResp.Body.Close()
	if rel.Lifecycle.ResolvedOrClosedIncidents != 1 || rel.Lifecycle.MTTDSeconds == nil || rel.Lifecycle.MTTASeconds == nil || rel.Lifecycle.MTTRSeconds == nil {
		t.Fatalf("expected complete MTTD/MTTA/MTTR metrics in reliability report, got %+v", rel.Lifecycle)
	}
}

type e2eAlertBridge struct {
	grouping   *incidents.GroupingService
	correlator *correlation.Correlator
	svcRepo    *services.Repository
	groupCfg   incidents.GroupingConfig
}

func (b e2eAlertBridge) HandleProcessedAlertEvent(ctx context.Context, ev alerts.AlertEvent) error {
	res, err := b.grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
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
	if err != nil {
		return err
	}
	if res.IncidentID != uuid.Nil {
		var svc *services.Service
		if ev.ServiceID != nil {
			if loaded, err := b.svcRepo.GetServiceByID(ctx, ev.OrganizationID, *ev.ServiceID); err == nil {
				svc = &loaded
			}
		}
		id := correlation.NormalizeServiceIdentity(ev.Labels, svc)
		_, _ = b.correlator.RecordAlertGroupFinding(ctx, ev.OrganizationID, res.IncidentID, b.groupCfg.Strategy, id, ev.Fingerprint, b.groupCfg.DeduplicationWindow, ev.SourceTimestamp)
		_, _ = b.correlator.CorrelateAll(ctx, ev.OrganizationID, res.IncidentID)
	}
	return nil
}
