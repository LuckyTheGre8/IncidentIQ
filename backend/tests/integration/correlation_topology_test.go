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

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestTopologyGraphProvenanceAndCorrelationFalsePositiveBoundaries(t *testing.T) {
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
	topoBuilder := topology.NewBuilder(svcRepo)
	logger := logging.New("info", "test", io.Discard)

	orgA, err := orgsRepo.CreateOrganization(ctx, "corr-org-a", "Correlation Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "corr-org-b", "Correlation Org B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	adminUser, _ := orgsRepo.CreateUser(ctx, "corr-admin@example.com", "Corr Admin", nil)
	respUser, _ := orgsRepo.CreateUser(ctx, "corr-resp@example.com", "Corr Responder", nil)
	viewerUser, _ := orgsRepo.CreateUser(ctx, "corr-view@example.com", "Corr Viewer", nil)
	otherAdmin, _ := orgsRepo.CreateUser(ctx, "corr-other@example.com", "Corr OrgB Admin", nil)

	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, adminUser.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respUser.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewerUser.ID, organizations.RoleViewer, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, otherAdmin.ID, organizations.RoleAdmin, "active")

	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvTest
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "local-dev-auth-signing-secret-cp11"
		case "WEBHOOK_SHARED_SECRET":
			return "webhook-secret-cp11-testing-1234"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	authn, err := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("auth config: %v", err)
	}
	devAuth := authn.(*auth.LocalDevAuthenticator)

	handler := app.NewHandler(app.Dependencies{
		Config:        cfg,
		Logger:        logger,
		Health:        health.NewRegistry(nil),
		Pool:          pool,
		Authenticator: authn,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := srv.Client()

	tokAdmin, _ := devAuth.IssueToken("sub-corr-admin", "corr-admin@example.com", "Corr Admin", time.Hour)
	tokResp, _ := devAuth.IssueToken("sub-corr-resp", "corr-resp@example.com", "Corr Responder", time.Hour)
	tokViewer, _ := devAuth.IssueToken("sub-corr-view", "corr-view@example.com", "Corr Viewer", time.Hour)
	tokOther, _ := devAuth.IssueToken("sub-corr-other", "corr-other@example.com", "Corr OrgB Admin", time.Hour)

	// 1. Register services across environments & tenants, update ownership, and add declared+observed dependencies.
	createSvc := func(token, orgID, slug, name, env, tier, team string) services.Service {
		t.Helper()
		resp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services", token, orgID, map[string]any{
			"slug":        slug,
			"name":        name,
			"environment": env,
			"tier":        tier,
			"owner_team":  team,
		})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /services %s/%s expected 201, got %d body=%s", slug, env, resp.StatusCode, string(raw))
		}
		var svc services.Service
		_ = json.NewDecoder(resp.Body).Decode(&svc)
		return svc
	}

	checkoutDemo := createSvc(tokAdmin, orgA.ID.String(), "checkout-api", "Checkout API", "demo", "critical", "checkout-team")
	ordersDemo := createSvc(tokAdmin, orgA.ID.String(), "orders-service", "Orders Service", "demo", "high", "orders-team")
	ordersDB := createSvc(tokAdmin, orgA.ID.String(), "orders-db", "Orders DB", "demo", "critical", "db-team")
	unrelatedDemo := createSvc(tokAdmin, orgA.ID.String(), "billing-worker", "Billing Worker", "demo", "low", "billing-team")
	checkoutStaging := createSvc(tokAdmin, orgA.ID.String(), "checkout-api", "Checkout API Staging", "staging", "standard", "checkout-team")
	foreignSvc := createSvc(tokOther, orgB.ID.String(), "checkout-api", "Foreign Checkout", "demo", "critical", "orgb-team")

	// Update ownership via PATCH /services/{id}.
	rPatchSvc := doAuthRequest(t, client, http.MethodPatch, srv.URL+"/api/v1/services/"+checkoutDemo.ID.String(), tokAdmin, orgA.ID.String(), map[string]any{
		"owner_team":  "payments-sre",
		"runbook_url": "https://runbooks.example.local/checkout-api",
	})
	_ = rPatchSvc.Body.Close()
	if rPatchSvc.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /services/{id} expected 200, got %d", rPatchSvc.StatusCode)
	}

	// Self-dependency and cross-tenant dependency rejected.
	rSelfDep := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services/"+checkoutDemo.ID.String()+"/dependencies", tokAdmin, orgA.ID.String(), map[string]string{
		"target_service_id": checkoutDemo.ID.String(),
		"environment":       "demo",
		"provenance":        "declared",
	})
	_ = rSelfDep.Body.Close()
	if rSelfDep.StatusCode != http.StatusBadRequest {
		t.Fatalf("self dependency expected 400, got %d", rSelfDep.StatusCode)
	}

	rCrossDep := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services/"+checkoutDemo.ID.String()+"/dependencies", tokAdmin, orgA.ID.String(), map[string]string{
		"target_service_id": foreignSvc.ID.String(),
		"environment":       "demo",
		"provenance":        "declared",
	})
	_ = rCrossDep.Body.Close()
	if rCrossDep.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-tenant dependency expected 400, got %d", rCrossDep.StatusCode)
	}

	// Environment mismatch dependency rejected (checkoutStaging vs ordersDemo in demo).
	rEnvMismatch := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services/"+checkoutStaging.ID.String()+"/dependencies", tokAdmin, orgA.ID.String(), map[string]string{
		"target_service_id": ordersDemo.ID.String(),
		"environment":       "demo",
		"provenance":        "declared",
	})
	_ = rEnvMismatch.Body.Close()
	if rEnvMismatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-environment dependency expected 400, got %d", rEnvMismatch.StatusCode)
	}

	// Add declared (checkout -> orders) and observed (checkout -> orders, orders -> orders-db) dependencies.
	addDep := func(srcID, tgtID uuid.UUID, prov string) {
		t.Helper()
		r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services/"+srcID.String()+"/dependencies", tokAdmin, orgA.ID.String(), map[string]string{
			"target_service_id": tgtID.String(),
			"environment":       "demo",
			"provenance":        prov,
		})
		_ = r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("POST dependency %s->%s (%s) expected 201, got %d", srcID, tgtID, prov, r.StatusCode)
		}
	}
	addDep(checkoutDemo.ID, ordersDemo.ID, services.ProvenanceDeclared)
	addDep(checkoutDemo.ID, ordersDemo.ID, services.ProvenanceObserved)
	addDep(ordersDemo.ID, ordersDB.ID, services.ProvenanceObserved)

	// Query GET /api/v1/topology?environment=demo&service_id=<ordersDemo>&depth=1.
	rTopo := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/topology?environment=demo&service_id="+ordersDemo.ID.String()+"&depth=1", tokViewer, orgA.ID.String(), nil)
	defer func() { _ = rTopo.Body.Close() }()
	if rTopo.StatusCode != http.StatusOK {
		t.Fatalf("GET /topology expected 200, got %d", rTopo.StatusCode)
	}
	var topoResp struct {
		Graph        topology.Graph        `json:"graph"`
		Neighborhood topology.Neighborhood `json:"neighborhood"`
	}
	if err := json.NewDecoder(rTopo.Body).Decode(&topoResp); err != nil {
		t.Fatalf("decode topology response: %v", err)
	}
	if len(topoResp.Graph.Nodes) != 4 || len(topoResp.Graph.Edges) != 3 {
		t.Fatalf("expected 4 demo nodes and 3 edges preserving provenances, got nodes=%d edges=%d", len(topoResp.Graph.Nodes), len(topoResp.Graph.Edges))
	}
	if len(topoResp.Neighborhood.Upstream) != 1 || len(topoResp.Neighborhood.Upstream[0].Provenances) != 2 {
		t.Fatalf("expected checkout-api upstream with declared+observed provenances, got %+v", topoResp.Neighborhood.Upstream)
	}
	if len(topoResp.Neighborhood.Downstream) != 1 || topoResp.Neighborhood.Downstream[0].Node.ServiceID != ordersDB.ID {
		t.Fatalf("expected orders-db downstream, got %+v", topoResp.Neighborhood.Downstream)
	}

	// 2. Record deployments & change markers around incident start window + false-positive distractors.
	incStart := time.Now().UTC().Add(-15 * time.Minute)
	postDeploy := func(svcID uuid.UUID, env, changeType, version, sha, summary string, at time.Time) deployments.Deployment {
		t.Helper()
		resp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/deployments", tokAdmin, orgA.ID.String(), map[string]any{
			"service_id":  svcID.String(),
			"environment": env,
			"change_type": changeType,
			"version":     version,
			"commit_sha":  sha,
			"summary":     summary,
			"actor":       "ci-bot",
			"metadata":    map[string]string{"api_token": "deploy-secret-must-redact"},
			"deployed_at": at.UTC().Format(time.RFC3339),
		})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /deployments %s expected 201, got %d body=%s", version, resp.StatusCode, string(raw))
		}
		var d deployments.Deployment
		_ = json.NewDecoder(resp.Body).Decode(&d)
		return d
	}

	// True positive candidates:
	depCheckout := postDeploy(checkoutDemo.ID, "demo", "deployment", "v2.1.0", "sha111", "Rollout v2.1.0", incStart.Add(-8*time.Minute))
	cfgOrders := postDeploy(ordersDemo.ID, "demo", "config_change", "cfg-timeout-100ms", "sha222", "Tightened DB pool timeout", incStart.Add(-12*time.Minute))

	// False-positive distractors (unrelated service, wrong env, too old, too far after start):
	depUnrelated := postDeploy(unrelatedDemo.ID, "demo", "deployment", "v9.9.9", "sha333", "Unrelated billing deploy", incStart.Add(-2*time.Minute))
	depWrongEnv := postDeploy(checkoutStaging.ID, "staging", "deployment", "v2.1.1-stg", "sha444", "Staging deploy", incStart.Add(-3*time.Minute))
	depTooOld := postDeploy(checkoutDemo.ID, "demo", "deployment", "v1.0.0", "sha000", "Old baseline", incStart.Add(-3*time.Hour))
	depTooLate := postDeploy(checkoutDemo.ID, "demo", "deployment", "v2.1.2-hotfix", "sha555", "Post-incident deploy", incStart.Add(20*time.Minute))

	// Verify GET /deployments secret redaction & tenant isolation.
	rDepsA := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/deployments?environment=demo", tokViewer, orgA.ID.String(), nil)
	defer func() { _ = rDepsA.Body.Close() }()
	var depsListA struct {
		Items []deployments.Deployment `json:"items"`
	}
	_ = json.NewDecoder(rDepsA.Body).Decode(&depsListA)
	for _, d := range depsListA.Items {
		if strings.Contains(d.Metadata["api_token"], "deploy-secret-must-redact") {
			t.Fatalf("deployment secret leaked in GET /deployments: %v", d.Metadata)
		}
	}
	rDepsB := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/deployments", tokOther, orgB.ID.String(), nil)
	defer func() { _ = rDepsB.Body.Close() }()
	var depsListB struct {
		Items []deployments.Deployment `json:"items"`
	}
	_ = json.NewDecoder(rDepsB.Body).Decode(&depsListB)
	if len(depsListB.Items) != 0 {
		t.Fatalf("expected 0 deployments visible to Org B, got %d", len(depsListB.Items))
	}

	// 3. Ingest alert through worker + pipeline AND open neighboring vs unrelated incidents.
	ingestion := alerts.NewIngestionService(pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
	grouping := incidents.NewGroupingService(pool, incRepo, auditRepo, incidents.DefaultGroupingConfig(), logger)
	correlator := correlation.NewCorrelator(pool, incRepo, svcRepo, topoBuilder, correlation.NewDeploymentLookup(depRepo), logger)

	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertSinkFunc(func(ctx context.Context, ev alerts.AlertEvent) error {
		res, gErr := grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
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
		if gErr != nil {
			return gErr
		}
		identity := correlation.NormalizeServiceIdentity(ev.Labels, &checkoutDemo)
		if _, rErr := correlator.RecordAlertGroupFinding(ctx, ev.OrganizationID, res.IncidentID, incidents.GroupByFingerprint, identity, ev.Fingerprint, 30*time.Minute, ev.SourceTimestamp); rErr != nil {
			return rErr
		}
		_, cErr := correlator.CorrelateAll(ctx, ev.OrganizationID, res.IncidentID)
		return cErr
	}), logger)

	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{WorkerID: "cp11-worker", BatchSize: 10}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)

	// Pre-create a neighbor incident on orders-service (5m earlier) and an unrelated incident on billing-worker (1m earlier).
	var incNeighbor, incUnrelated incidents.Incident
	if err := openTxCreateIncident(ctx, pool, incRepo, orgA.ID, ordersDemo.ID, "Orders DB connection saturation", "high", incStart.Add(-5*time.Minute), &incNeighbor); err != nil {
		t.Fatalf("create neighbor incident: %v", err)
	}
	if err := openTxCreateIncident(ctx, pool, incRepo, orgA.ID, unrelatedDemo.ID, "Billing batch delay", "low", incStart.Add(-1*time.Minute), &incUnrelated); err != nil {
		t.Fatalf("create unrelated incident: %v", err)
	}

	rawAlert := makeAlertmanagerJSON(t, "firing", "DemoHighHTTPErrorRate", "checkout-api", "critical", "fp-checkout-corr", incStart, time.Time{}, "5xx spike")
	var whPayload alerts.AlertmanagerWebhookPayload
	_ = json.Unmarshal(rawAlert, &whPayload)
	if _, err := ingestion.IngestAlertmanagerWebhook(ctx, alerts.WebhookTarget{OrganizationID: orgA.ID}, whPayload, "req-corr-1"); err != nil {
		t.Fatalf("ingest checkout alert: %v", err)
	}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatalf("worker ProcessOnce: %v", err)
	}

	allIncs, _ := incRepo.ListIncidents(ctx, orgA.ID, 20, 0)
	var checkoutIncID uuid.UUID
	for _, it := range allIncs {
		if it.ServiceID != nil && *it.ServiceID == checkoutDemo.ID {
			checkoutIncID = it.ID
			break
		}
	}
	if checkoutIncID == uuid.Nil {
		t.Fatal("expected checkout-api incident opened by worker")
	}

	// 4. Re-run correlation via HTTP API and verify findings + disclaimers + zero false positives.
	rCorr := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents/"+checkoutIncID.String()+"/correlate", tokResp, orgA.ID.String(), nil)
	defer func() { _ = rCorr.Body.Close() }()
	if rCorr.StatusCode != http.StatusOK {
		t.Fatalf("POST /incidents/{id}/correlate expected 200, got %d", rCorr.StatusCode)
	}

	rIncDetail := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/incidents/"+checkoutIncID.String(), tokViewer, orgA.ID.String(), nil)
	defer func() { _ = rIncDetail.Body.Close() }()
	var detail struct {
		Incident     incidents.Incident    `json:"incident"`
		Alerts       []any                 `json:"alerts"`
		Correlations []correlation.Finding `json:"correlations"`
	}
	if err := json.NewDecoder(rIncDetail.Body).Decode(&detail); err != nil {
		t.Fatalf("decode incident detail: %v", err)
	}

	// Expected 4 deterministic correlations:
	// 1. alert_group (fp-checkout-corr)
	// 2. topology_dependency (incNeighbor on orders-service)
	// 3. deployment_proximity (depCheckout on checkout-api demo)
	// 4. config_change_proximity (cfgOrders on orders-service demo)
	if len(detail.Correlations) != 4 {
		t.Fatalf("expected exact 4 correlations (no false positives), got %d: %+v", len(detail.Correlations), detail.Correlations)
	}

	seenDeps := make(map[uuid.UUID]bool)
	seenIncs := make(map[uuid.UUID]bool)
	for _, f := range detail.Correlations {
		if f.IsCausalProof {
			t.Fatalf("correlation incorrectly marked IsCausalProof=true: %+v", f)
		}
		if f.RuleName == "" || f.Reason == "" || f.Disclaimer == "" {
			t.Fatalf("correlation missing rule/reason/disclaimer: %+v", f)
		}
		if f.DeploymentID != nil {
			seenDeps[*f.DeploymentID] = true
		}
		if f.RelatedIncidentID != nil {
			seenIncs[*f.RelatedIncidentID] = true
		}
	}

	if !seenDeps[depCheckout.ID] || !seenDeps[cfgOrders.ID] {
		t.Fatalf("expected depCheckout and cfgOrders correlated, seenDeps=%v", seenDeps)
	}
	if seenDeps[depUnrelated.ID] || seenDeps[depWrongEnv.ID] || seenDeps[depTooOld.ID] || seenDeps[depTooLate.ID] {
		t.Fatalf("false-positive deployment leaked into correlations: %v", seenDeps)
	}
	if !seenIncs[incNeighbor.ID] || seenIncs[incUnrelated.ID] {
		t.Fatalf("expected incNeighbor correlated and incUnrelated excluded, seenIncs=%v", seenIncs)
	}
}

func openTxCreateIncident(
	ctx context.Context,
	pool *pgxpool.Pool,
	incRepo *incidents.Repository,
	orgID, serviceID uuid.UUID,
	title, severity string,
	openedAt time.Time,
	out *incidents.Incident,
) error {
	return database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		created, err := incRepo.CreateIncidentTx(ctx, tx, orgID, incidents.CreateIncidentParams{
			ServiceID: &serviceID,
			Title:     title,
			Severity:  severity,
			OpenedAt:  openedAt,
		})
		if err != nil {
			return err
		}
		*out = created
		return nil
	})
}
