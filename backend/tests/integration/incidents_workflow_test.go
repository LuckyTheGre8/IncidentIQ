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
	"sync"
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

func TestIncidentAlertGroupingReopenWindowsAndConcurrency(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	org, err := orgsRepo.CreateOrganization(ctx, "grp-org", "Grouping Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := orgsRepo.CreateUser(ctx, "grp-responder@example.com", "Grouping Responder", nil)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, org.ID, user.ID, organizations.RoleResponder, "active"); err != nil {
		t.Fatalf("add membership: %v", err)
	}
	svc, err := svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug:        "checkout-api",
		Name:        "Checkout API",
		Environment: "demo",
		Tier:        "critical",
	})
	if err != nil {
		t.Fatalf("create service: %v", err)
	}

	ingestion := alerts.NewIngestionService(pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
	grouping := incidents.NewGroupingService(pool, incRepo, auditRepo, incidents.GroupingConfig{
		Strategy:            incidents.GroupByFingerprint,
		DeduplicationWindow: 30 * time.Minute,
		ReopenWindow:        15 * time.Minute,
	}, logger)
	workflow := incidents.NewWorkflowService(pool, incRepo, svcRepo, orgsRepo, auditRepo, logger)

	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertSinkFunc(func(ctx context.Context, ev alerts.AlertEvent) error {
		_, err := grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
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
		return err
	}), logger)

	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{WorkerID: "cp10-worker", BatchSize: 20}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)

	ingestAndProcess := func(status, severity, fp string, ts time.Time) {
		var ends time.Time
		starts := ts
		if status == "resolved" {
			starts = ts.Add(-time.Minute)
			ends = ts
		}
		raw := makeAlertmanagerJSON(t, status, "DemoHighHTTPErrorRate", "checkout-api", severity, fp, starts, ends, "description "+severity)
		var p alerts.AlertmanagerWebhookPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		if _, err := ingestion.IngestAlertmanagerWebhook(ctx, alerts.WebhookTarget{OrganizationID: org.ID}, p, "req-"+fp); err != nil {
			t.Fatalf("ingest webhook: %v", err)
		}
		if _, err := worker.ProcessOnce(ctx); err != nil {
			t.Fatalf("worker ProcessOnce: %v", err)
		}
	}

	// 1. Initial medium alert opens Incident #1.
	t0 := time.Now().UTC().Add(-20 * time.Minute)
	ingestAndProcess("firing", "medium", "fp-group-1", t0)

	// 2. Repeated high alert on same fingerprint escalates severity to high on same Incident #1.
	ingestAndProcess("firing", "high", "fp-group-1", t0.Add(time.Minute))

	// 3. Lower low alert does not downgrade severity, and resolved alert keeps Incident #1 open.
	ingestAndProcess("firing", "low", "fp-group-1", t0.Add(2*time.Minute))
	ingestAndProcess("resolved", "high", "fp-group-1", t0.Add(3*time.Minute))

	listed, err := incRepo.ListIncidents(ctx, org.ID, 20, 0)
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 grouped incident, got %d err=%v", len(listed), err)
	}
	inc := listed[0]
	if inc.Status != incidents.StatusOpen || inc.Severity != incidents.SeverityHigh {
		t.Fatalf("expected open+high incident after signals, got status=%s severity=%s", inc.Status, inc.Severity)
	}
	if inc.ServiceID == nil || *inc.ServiceID != svc.ID {
		t.Fatalf("expected incident linked to service %s, got %v", svc.ID, inc.ServiceID)
	}
	linkedAlerts, err := incRepo.ListIncidentAlerts(ctx, org.ID, inc.ID, 20)
	if err != nil || len(linkedAlerts) != 4 {
		t.Fatalf("expected 4 linked alerts on Incident #1, got %d err=%v", len(linkedAlerts), err)
	}

	// 4. Resolve Incident #1, verify reopen within ReopenWindow and no reopen for historical alert.
	resolvedInc, err := workflow.Resolve(ctx, org.ID, inc.ID, user.ID, "Mitigated upstream", "req-res-1")
	if err != nil || resolvedInc.Status != incidents.StatusResolved || resolvedInc.ResolvedAt == nil {
		t.Fatalf("resolve failed: %+v err=%v", resolvedInc, err)
	}

	// Historical alert BEFORE resolved_at must NOT reopen.
	ingestAndProcess("firing", "medium", "fp-group-1", resolvedInc.ResolvedAt.Add(-30*time.Second))
	afterHist, _ := incRepo.GetIncidentByID(ctx, org.ID, inc.ID)
	if afterHist.Status != incidents.StatusResolved {
		t.Fatalf("historical firing alert must not reopen resolved incident, got %s", afterHist.Status)
	}

	// Fresh firing alert WITHIN 15m of resolved_at DOES reopen Incident #1.
	ingestAndProcess("firing", "critical", "fp-group-1", resolvedInc.ResolvedAt.Add(2*time.Minute))
	reopenedInc, _ := incRepo.GetIncidentByID(ctx, org.ID, inc.ID)
	if reopenedInc.Status != incidents.StatusOpen || reopenedInc.Severity != incidents.SeverityCritical || reopenedInc.ResolvedAt != nil {
		t.Fatalf("expected reopened open+critical incident, got %+v", reopenedInc)
	}

	// Resolve again, then close -> fresh firing alert opens a NEW Incident #2 instead of reopening closed incident.
	resolvedAgain, err := workflow.Resolve(ctx, org.ID, inc.ID, user.ID, "Fixed permanently", "req-res-2")
	if err != nil {
		t.Fatalf("second resolve failed: %v", err)
	}
	if _, err := workflow.Close(ctx, org.ID, resolvedAgain.ID, user.ID, "Post-review complete", "req-close-1"); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	ingestAndProcess("firing", "high", "fp-group-1", time.Now().UTC().Add(time.Minute))

	listedAfterClosed, err := incRepo.ListIncidents(ctx, org.ID, 20, 0)
	if err != nil || len(listedAfterClosed) != 2 {
		t.Fatalf("expected new Incident #2 after closed Incident #1, got %d err=%v", len(listedAfterClosed), err)
	}

	// 5. Concurrent alert grouping race safety: 8 goroutines for an unseen fingerprint -> 1 incident.
	const burst = 8
	var signals []incidents.AlertSignal
	for i := 0; i < burst; i++ {
		raw := makeAlertmanagerJSON(t, "firing", "DemoConcurrentAlert", "checkout-api", "high", "fp-concurrent-race",
			time.Now().UTC().Add(time.Duration(i)*time.Second), time.Time{}, fmt.Sprintf("burst %d", i))
		var p alerts.AlertmanagerWebhookPayload
		_ = json.Unmarshal(raw, &p)
		res, err := ingestion.IngestAlertmanagerWebhook(ctx, alerts.WebhookTarget{OrganizationID: org.ID}, p, fmt.Sprintf("req-conc-%d", i))
		if err != nil {
			t.Fatalf("ingest burst %d: %v", i, err)
		}
		ev, err := alertsRepo.GetEventByID(ctx, org.ID, res.AlertEventIDs[0])
		if err != nil {
			t.Fatalf("get event %d: %v", i, err)
		}
		signals = append(signals, incidents.AlertSignal{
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
	}

	var wg sync.WaitGroup
	incIDs := make([]uuid.UUID, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := grouping.AssociateAlertSignal(ctx, signals[idx])
			if err != nil {
				t.Errorf("concurrent AssociateAlertSignal[%d]: %v", idx, err)
				return
			}
			incIDs[idx] = res.IncidentID
		}(i)
	}
	wg.Wait()

	firstID := incIDs[0]
	if firstID == uuid.Nil {
		t.Fatal("expected non-nil concurrent incident ID")
	}
	for i := 1; i < burst; i++ {
		if incIDs[i] != firstID {
			t.Fatalf("concurrent grouping split into multiple incidents: %s vs %s", firstID, incIDs[i])
		}
	}
	concAlerts, err := incRepo.ListIncidentAlerts(ctx, org.ID, firstID, 20)
	if err != nil || len(concAlerts) != burst {
		t.Fatalf("expected all %d concurrent alerts linked to %s, got %d err=%v", burst, firstID, len(concAlerts), err)
	}
}

type alertSinkFunc func(ctx context.Context, ev alerts.AlertEvent) error

func (f alertSinkFunc) HandleProcessedAlertEvent(ctx context.Context, ev alerts.AlertEvent) error {
	return f(ctx, ev)
}

func TestIncidentWorkflowHTTPPermissionsTransitionsAndAudit(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "wf-org-a", "Workflow Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "wf-org-b", "Workflow Org B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	respUser, _ := orgsRepo.CreateUser(ctx, "wf-resp@example.com", "WF Responder", nil)
	viewerUser, _ := orgsRepo.CreateUser(ctx, "wf-view@example.com", "WF Viewer", nil)
	assigneeUser, _ := orgsRepo.CreateUser(ctx, "wf-oncall@example.com", "WF OnCall", nil)
	outsiderUser, _ := orgsRepo.CreateUser(ctx, "wf-outsider@example.com", "WF Outsider", nil)

	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respUser.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewerUser.ID, organizations.RoleViewer, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, assigneeUser.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgB.ID, outsiderUser.ID, organizations.RoleOwner, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug:        "orders-service",
		Name:        "Orders Service",
		Environment: "production",
		Tier:        "high",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvTest
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "local-dev-auth-signing-secret-cp10"
		case "WEBHOOK_SHARED_SECRET":
			return "webhook-secret-cp10-testing-1234"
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
		Logger:        logging.New("info", "test", io.Discard),
		Health:        health.NewRegistry(nil),
		Pool:          pool,
		Authenticator: authn,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := srv.Client()

	tokResp, _ := devAuth.IssueToken("sub-wf-resp", "wf-resp@example.com", "WF Responder", time.Hour)
	tokViewer, _ := devAuth.IssueToken("sub-wf-view", "wf-view@example.com", "WF Viewer", time.Hour)
	tokOutsider, _ := devAuth.IssueToken("sub-wf-out", "wf-outsider@example.com", "WF Outsider", time.Hour)

	// 1. Responder creates incident; viewer is denied (403).
	createViewer := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents", tokViewer, orgA.ID.String(), map[string]any{
		"title": "Should fail", "severity": "high",
	})
	_ = createViewer.Body.Close()
	if createViewer.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /incidents expected 403, got %d", createViewer.StatusCode)
	}

	createResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents", tokResp, orgA.ID.String(), map[string]any{
		"title":       "Elevated order latency",
		"description": "p95 > 800ms",
		"severity":    "high",
	})
	defer func() { _ = createResp.Body.Close() }()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("responder POST /incidents expected 201, got %d", createResp.StatusCode)
	}
	var inc incidents.Incident
	if err := json.NewDecoder(createResp.Body).Decode(&inc); err != nil {
		t.Fatalf("decode created incident: %v", err)
	}
	incURL := srv.URL + "/api/v1/incidents/" + inc.ID.String()

	// 2. Viewer can read incident & timeline, denied on write actions.
	for _, path := range []string{"", "/timeline"} {
		r := doAuthRequest(t, client, http.MethodGet, incURL+path, tokViewer, orgA.ID.String(), nil)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("viewer GET %s expected 200, got %d", path, r.StatusCode)
		}
	}
	for _, action := range []string{"/acknowledge", "/assign", "/investigate", "/resolve", "/reopen", "/close", "/timeline"} {
		r := doAuthRequest(t, client, http.MethodPost, incURL+action, tokViewer, orgA.ID.String(), map[string]any{"comment": "nope", "reason": "nope"})
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer POST %s expected 403, got %d", action, r.StatusCode)
		}
	}

	// 3. Cross-tenant isolation: Org B owner cannot read Org A incident.
	rCross := doAuthRequest(t, client, http.MethodGet, incURL, tokOutsider, orgB.ID.String(), nil)
	_ = rCross.Body.Close()
	if rCross.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant GET incident expected 404, got %d", rCross.StatusCode)
	}

	// 4. Invalid transitions and invalid inputs rejected before resolution.
	// Cannot close directly from open (409).
	rDirectClose := doAuthRequest(t, client, http.MethodPost, incURL+"/close", tokResp, orgA.ID.String(), map[string]any{"reason": "skip"})
	_ = rDirectClose.Body.Close()
	if rDirectClose.StatusCode != http.StatusConflict {
		t.Fatalf("open -> close expected 409, got %d", rDirectClose.StatusCode)
	}

	// Cannot pass arbitrary status or severity on PATCH (400).
	rBadPatch := doAuthRequest(t, client, http.MethodPatch, incURL, tokResp, orgA.ID.String(), map[string]any{"status": "banana"})
	_ = rBadPatch.Body.Close()
	if rBadPatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH invalid status expected 400, got %d", rBadPatch.StatusCode)
	}

	// Cannot assign user from Org B into Org A incident (400).
	rBadAssign := doAuthRequest(t, client, http.MethodPost, incURL+"/assign", tokResp, orgA.ID.String(), map[string]any{
		"assignee_user_id": outsiderUser.ID.String(),
	})
	_ = rBadAssign.Body.Close()
	if rBadAssign.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-org assignee expected 400, got %d", rBadAssign.StatusCode)
	}

	// 5. Full valid lifecycle: acknowledge -> assign (+service transfer) -> investigate -> comment -> resolve -> reopen -> resolve -> close.
	checkAction := func(method, url string, body any, wantStatus int, wantState string) incidents.Incident {
		t.Helper()
		resp := doAuthRequest(t, client, method, url, tokResp, orgA.ID.String(), body)
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != wantStatus {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s expected %d, got %d body=%s", method, url, wantStatus, resp.StatusCode, string(raw))
		}
		var out incidents.Incident
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode incident response: %v", err)
		}
		if wantState != "" && out.Status != wantState {
			t.Fatalf("%s %s expected status=%q, got %q", method, url, wantState, out.Status)
		}
		return out
	}

	ackOut := checkAction(http.MethodPost, incURL+"/acknowledge", map[string]string{"comment": "On it"}, http.StatusOK, incidents.StatusAcknowledged)
	if ackOut.AcknowledgedAt == nil || ackOut.AssigneeUserID == nil || *ackOut.AssigneeUserID != respUser.ID {
		t.Fatalf("expected acknowledged_at and default assignee set, got %+v", ackOut)
	}

	assignOut := checkAction(http.MethodPost, incURL+"/assign", map[string]string{
		"assignee_user_id": assigneeUser.ID.String(),
		"service_id":       svcA.ID.String(),
		"reason":           "Transferring to Orders primary",
	}, http.StatusOK, incidents.StatusAcknowledged)
	if assignOut.AssigneeUserID == nil || *assignOut.AssigneeUserID != assigneeUser.ID || assignOut.ServiceID == nil || *assignOut.ServiceID != svcA.ID {
		t.Fatalf("expected updated assignee and service ownership, got %+v", assignOut)
	}

	_ = checkAction(http.MethodPost, incURL+"/investigate", map[string]string{"reason": "Checking DB locks"}, http.StatusOK, incidents.StatusInvestigating)

	rComment := doAuthRequest(t, client, http.MethodPost, incURL+"/timeline", tokResp, orgA.ID.String(), map[string]string{
		"comment": "Rolled back bad index config; bearer=secret-comment-token",
	})
	_ = rComment.Body.Close()
	if rComment.StatusCode != http.StatusCreated {
		t.Fatalf("POST /timeline expected 201, got %d", rComment.StatusCode)
	}

	_ = checkAction(http.MethodPost, incURL+"/resolve", map[string]string{"summary": "Latency normalized"}, http.StatusOK, incidents.StatusResolved)

	// Reopen requires non-empty reason (400 if empty, 200 if provided).
	rEmptyReopen := doAuthRequest(t, client, http.MethodPost, incURL+"/reopen", tokResp, orgA.ID.String(), map[string]string{})
	_ = rEmptyReopen.Body.Close()
	if rEmptyReopen.StatusCode != http.StatusBadRequest {
		t.Fatalf("reopen without reason expected 400, got %d", rEmptyReopen.StatusCode)
	}

	reopenOut := checkAction(http.MethodPost, incURL+"/reopen", map[string]string{"reason": "Regression observed"}, http.StatusOK, incidents.StatusOpen)
	if reopenOut.ResolvedAt != nil {
		t.Fatalf("expected resolved_at cleared on reopen, got %v", reopenOut.ResolvedAt)
	}

	_ = checkAction(http.MethodPost, incURL+"/resolve", map[string]string{"summary": "Verified stable"}, http.StatusOK, incidents.StatusResolved)
	closedOut := checkAction(http.MethodPost, incURL+"/close", map[string]string{"reason": "Done"}, http.StatusOK, incidents.StatusClosed)
	if closedOut.ClosedAt == nil {
		t.Fatal("expected closed_at populated on close")
	}

	// Reopen on closed incident MUST fail with 409 Conflict.
	rClosedReopen := doAuthRequest(t, client, http.MethodPost, incURL+"/reopen", tokResp, orgA.ID.String(), map[string]string{"reason": "Try reopen closed"})
	_ = rClosedReopen.Body.Close()
	if rClosedReopen.StatusCode != http.StatusConflict {
		t.Fatalf("reopen closed incident expected 409, got %d", rClosedReopen.StatusCode)
	}

	// 6. Verify chronological timeline & audit records.
	rTL := doAuthRequest(t, client, http.MethodGet, incURL+"/timeline", tokResp, orgA.ID.String(), nil)
	defer func() { _ = rTL.Body.Close() }()
	var tlBody struct {
		Items []incidents.TimelineEvent `json:"items"`
	}
	if err := json.NewDecoder(rTL.Body).Decode(&tlBody); err != nil {
		t.Fatalf("decode timeline: %v", err)
	}
	if len(tlBody.Items) != 9 {
		t.Fatalf("expected 9 chronological timeline events, got %d", len(tlBody.Items))
	}
	for _, ev := range tlBody.Items {
		if strings.Contains(ev.Summary, "secret-comment-token") {
			t.Fatalf("raw token leaked into timeline comment: %q", ev.Summary)
		}
		if ev.RequestID == "" || ev.ActorUserID == nil {
			t.Fatalf("expected actor_user_id and request_id on timeline event %+v", ev)
		}
	}

	audits, err := auditRepo.ListByOrganization(ctx, orgA.ID, 50, 0)
	if err != nil || len(audits) < 9 {
		t.Fatalf("expected >= 9 audit events for incident lifecycle, got %d err=%v", len(audits), err)
	}
}
