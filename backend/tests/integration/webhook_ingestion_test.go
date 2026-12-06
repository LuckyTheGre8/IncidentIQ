//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func sendSignedWebhook(t *testing.T, client *http.Client, url, secret string, ts time.Time, orgID, sourceID string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new webhook request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(security.HeaderWebhookTimestamp, strconv.FormatInt(ts.UTC().Unix(), 10))
	req.Header.Set(security.HeaderWebhookSignature, security.SignWebhookPayload(secret, ts, body))
	if orgID != "" {
		req.Header.Set(auth.HeaderOrganizationID, orgID)
	}
	if sourceID != "" {
		req.Header.Set(security.HeaderAlertSourceID, sourceID)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("send signed webhook: %v", err)
	}
	return resp
}

func makeAlertmanagerJSON(t *testing.T, status, alertname, serviceName, severity, fingerprint string, startsAt, endsAt time.Time, secretNote string) []byte {
	t.Helper()
	alert := map[string]any{
		"status": status,
		"labels": map[string]string{
			"alertname":                   alertname,
			"service_name":                serviceName,
			"deployment_environment_name": "demo",
			"severity":                    severity,
		},
		"annotations": map[string]string{
			"summary":     alertname + " on " + serviceName,
			"description": secretNote,
		},
		"startsAt":    startsAt.UTC().Format(time.RFC3339),
		"fingerprint": fingerprint,
	}
	if !endsAt.IsZero() {
		alert["endsAt"] = endsAt.UTC().Format(time.RFC3339)
	}
	payload := map[string]any{
		"version": "4",
		"status":  status,
		"alerts":  []any{alert},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal Alertmanager payload: %v", err)
	}
	return raw
}

func TestWebhookIntakeReplayDuplicatesLateEventsAndTenantIsolation(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "intake-org-a", "Intake Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "intake-org-b", "Intake Org B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	userA, err := orgsRepo.CreateUser(ctx, "intake-resp@example.com", "Intake Responder", nil)
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, userA.ID, organizations.RoleResponder, "active"); err != nil {
		t.Fatalf("add orgA membership: %v", err)
	}
	userB, err := orgsRepo.CreateUser(ctx, "intake-orgb@example.com", "Org B Viewer", nil)
	if err != nil {
		t.Fatalf("create userB: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgB.ID, userB.ID, organizations.RoleViewer, "active"); err != nil {
		t.Fatalf("add orgB membership: %v", err)
	}

	checkoutSvc, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug:        "checkout-api",
		Name:        "Checkout API",
		Environment: "demo",
		Tier:        "critical",
	})
	if err != nil {
		t.Fatalf("create checkout service: %v", err)
	}

	sourceSecret := "per-source-bearer-secret-11223344"
	srcA, err := alertsRepo.CreateSource(ctx, orgA.ID, "prom-alertmanager", "alertmanager", security.HashWebhookSecret(sourceSecret))
	if err != nil {
		t.Fatalf("create alert source: %v", err)
	}

	devSecret := "local-dev-auth-signing-secret-cp09"
	webhookSecret := "global-webhook-secret-cp09-998877"
	cfg, err := config.LoadFromEnv(func(key string) string {
		switch key {
		case "INCIDENTIQ_ENV":
			return config.EnvTest
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return devSecret
		case "WEBHOOK_SHARED_SECRET":
			return webhookSecret
		case "WEBHOOK_MAX_BODY_BYTES":
			return "1024"
		case "WEBHOOK_REPLAY_WINDOW":
			return "2m"
		case "WEBHOOK_RATE_LIMIT_RPS":
			return "100"
		case "WEBHOOK_RATE_LIMIT_BURST":
			return "100"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	authn, err := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("authenticator: %v", err)
	}
	devAuth := authn.(*auth.LocalDevAuthenticator)

	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)
	handler := app.NewHandler(app.Dependencies{
		Config:        cfg,
		Logger:        logger,
		Health:        health.NewRegistry(logger),
		Pool:          pool,
		Authenticator: authn,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := srv.Client()

	now := time.Now().UTC()
	baseFireAt := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)
	validBody := makeAlertmanagerJSON(t, "firing", "DemoHighHTTPErrorRate", "checkout-api", "critical", "fp-checkout-5xx", baseFireAt, time.Time{}, "token=should-never-store-raw-token")

	// 1. Rejection checks create zero DB records.
	// 1a. Stale replay timestamp -> 401.
	respStale := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now.Add(-10*time.Minute), orgA.ID.String(), "", validBody)
	_ = respStale.Body.Close()
	if respStale.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on stale HMAC replay timestamp, got %d", respStale.StatusCode)
	}

	// 1b. Cross-tenant source mismatch -> 401.
	respMismatch := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, orgB.ID.String(), srcA.ID.String(), validBody)
	_ = respMismatch.Body.Close()
	if respMismatch.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on mismatched X-Alert-Source-ID vs X-Organization-ID, got %d", respMismatch.StatusCode)
	}

	// 1c. Ambiguous multi-org request without tenant scope -> 400.
	respAmbig := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, "", "", validBody)
	_ = respAmbig.Body.Close()
	if respAmbig.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when multiple orgs exist and scope omitted, got %d", respAmbig.StatusCode)
	}

	// 1d. Invalid timestamp (endsAt < startsAt) -> 400.
	badResolved := makeAlertmanagerJSON(t, "resolved", "DemoHighHTTPErrorRate", "checkout-api", "critical", "fp-checkout-5xx", baseFireAt, baseFireAt.Add(-time.Minute), "bad window")
	respBadTS := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, orgA.ID.String(), "", badResolved)
	_ = respBadTS.Body.Close()
	if respBadTS.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for resolved alert with endsAt < startsAt, got %d", respBadTS.StatusCode)
	}

	// 1e. Oversized body -> 413.
	oversized := bytes.Repeat([]byte(" "), 1200)
	respBig := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, orgA.ID.String(), "", oversized)
	_ = respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized webhook, got %d", respBig.StatusCode)
	}

	if evs, _ := alertsRepo.ListEventsByOrg(ctx, orgA.ID, 50, 0); len(evs) != 0 {
		t.Fatalf("expected 0 alert events after rejections, got %d", len(evs))
	}

	// 2. Concurrent duplicate deliveries using per-source Bearer auth produce exactly ONE event and ONE job.
	const concurrentDeliveries = 8
	var wg sync.WaitGroup
	var acceptedTotal, dedupTotal atomic.Int64
	for i := 0; i < concurrentDeliveries; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/webhooks/alertmanager", bytes.NewReader(validBody))
			if err != nil {
				t.Errorf("new req: %v", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+sourceSecret)
			req.Header.Set(security.HeaderAlertSourceID, srcA.ID.String())
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("do req: %v", err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusAccepted {
				t.Errorf("expected 202 on concurrent delivery, got %d", resp.StatusCode)
				return
			}
			var res alerts.WebhookIngestResult
			if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
				t.Errorf("decode res: %v", err)
				return
			}
			acceptedTotal.Add(int64(res.Accepted))
			dedupTotal.Add(int64(res.Deduplicated))
		}()
	}
	wg.Wait()

	if acceptedTotal.Load() != 1 || dedupTotal.Load() != concurrentDeliveries-1 {
		t.Fatalf("expected accepted=1 deduplicated=%d, got accepted=%d deduplicated=%d", concurrentDeliveries-1, acceptedTotal.Load(), dedupTotal.Load())
	}

	// 3. Resolved transition + late/out-of-order firing transition share fingerprint without overwriting or duplicating.
	resolvedAt := baseFireAt.Add(5 * time.Minute)
	resolvedBody := makeAlertmanagerJSON(t, "resolved", "DemoHighHTTPErrorRate", "checkout-api", "critical", "fp-checkout-5xx", baseFireAt, resolvedAt, "recovered")
	rRes := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, orgA.ID.String(), "", resolvedBody)
	_ = rRes.Body.Close()
	if rRes.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for resolved transition, got %d", rRes.StatusCode)
	}

	lateBody := makeAlertmanagerJSON(t, "firing", "DemoHighHTTPErrorRate", "checkout-api", "critical", "fp-checkout-5xx", baseFireAt.Add(-4*time.Minute), time.Time{}, "delayed packet")
	for repeat := 0; repeat < 2; repeat++ {
		rLate := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, orgA.ID.String(), "", lateBody)
		_ = rLate.Body.Close()
		if rLate.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 for late delivery repeat=%d, got %d", repeat, rLate.StatusCode)
		}
	}

	eventsA, err := alertsRepo.ListEventsByOrg(ctx, orgA.ID, 50, 0)
	if err != nil {
		t.Fatalf("list orgA alerts: %v", err)
	}
	if len(eventsA) != 3 {
		t.Fatalf("expected 3 alert events (initial firing, resolved, late firing), got %d", len(eventsA))
	}
	for _, ev := range eventsA {
		if ev.Fingerprint != "fp-checkout-5xx" {
			t.Fatalf("unexpected fingerprint %q", ev.Fingerprint)
		}
		if ev.ServiceID == nil || *ev.ServiceID != checkoutSvc.ID {
			t.Fatalf("expected alert linked to checkout-api service %s, got %v", checkoutSvc.ID, ev.ServiceID)
		}
		if strings.Contains(ev.Annotations["description"], "should-never-store-raw-token") {
			t.Fatalf("raw token leaked into stored alert annotations: %q", ev.Annotations["description"])
		}
	}

	orgBJobs, err := jobsRepo.ListJobsByOrg(ctx, orgB.ID, "", 50, 0)
	if err != nil || len(orgBJobs) != 0 {
		t.Fatalf("expected 0 jobs in orgB, got %d err=%v", len(orgBJobs), err)
	}
	orgAJobs, err := jobsRepo.ListJobsByOrg(ctx, orgA.ID, jobs.StatusPending, 50, 0)
	if err != nil || len(orgAJobs) != 3 {
		t.Fatalf("expected 3 pending jobs in orgA, got %d err=%v", len(orgAJobs), err)
	}
	orgAOutbox, err := jobsRepo.ListOutboxByOrg(ctx, orgA.ID, 50)
	if err != nil || len(orgAOutbox) != 3 {
		t.Fatalf("expected 3 outbox events in orgA, got %d err=%v", len(orgAOutbox), err)
	}

	// 4. GET /api/v1/alerts enforces strict tenant scoping.
	tokA, _ := devAuth.IssueToken("sub-a", "intake-resp@example.com", "Intake Responder", time.Hour)
	tokB, _ := devAuth.IssueToken("sub-b", "intake-orgb@example.com", "Org B Viewer", time.Hour)

	listRespA := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/alerts", tokA, orgA.ID.String(), nil)
	defer func() { _ = listRespA.Body.Close() }()
	if listRespA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/alerts for orgA, got %d", listRespA.StatusCode)
	}
	var listBodyA struct {
		Items []alerts.AlertEvent `json:"items"`
	}
	if err := json.NewDecoder(listRespA.Body).Decode(&listBodyA); err != nil || len(listBodyA.Items) != 3 {
		t.Fatalf("expected 3 alert items for orgA, got %d err=%v", len(listBodyA.Items), err)
	}

	listRespB := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/alerts", tokB, orgB.ID.String(), nil)
	defer func() { _ = listRespB.Body.Close() }()
	if listRespB.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/alerts for orgB, got %d", listRespB.StatusCode)
	}
	var listBodyB struct {
		Items []alerts.AlertEvent `json:"items"`
	}
	if err := json.NewDecoder(listRespB.Body).Decode(&listBodyB); err != nil || len(listBodyB.Items) != 0 {
		t.Fatalf("expected 0 alert items for orgB, got %d err=%v", len(listBodyB.Items), err)
	}

	// Verify audit trail recorded alert.ingested entries for orgA.
	auditsA, err := auditRepo.ListByOrganization(ctx, orgA.ID, 50, 0)
	if err != nil || len(auditsA) < 3 {
		t.Fatalf("expected >= 3 audit records for orgA, got %d err=%v", len(auditsA), err)
	}
}

type flakyAlertSink struct {
	failRemaining atomic.Int32
	alwaysFail    atomic.Bool
	seenStatuses  []string
	mu            sync.Mutex
}

func (f *flakyAlertSink) HandleProcessedAlertEvent(_ context.Context, ev alerts.AlertEvent) error {
	if f.alwaysFail.Load() {
		return errors.New("downstream correlation unreachable secret_key=super-secret-sink-val")
	}
	if f.failRemaining.Add(-1) >= 0 {
		return errors.New("transient downstream timeout")
	}
	f.mu.Lock()
	f.seenStatuses = append(f.seenStatuses, ev.Status)
	f.mu.Unlock()
	return nil
}

func TestWebhookWorkerRetryDeadLetterReplayAndCrashRecovery(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)

	org, err := orgsRepo.CreateOrganization(ctx, "worker-org", "Worker Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	logger := logging.New("info", "test", io.Discard)
	ingestion := alerts.NewIngestionService(pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
	target := alerts.WebhookTarget{OrganizationID: org.ID}

	// Ingest one firing + one resolved event.
	fireAt := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	var batchPayload alerts.AlertmanagerWebhookPayload
	rawBatch := makeAlertmanagerJSON(t, "firing", "DemoServiceDown", "orders-service", "critical", "fp-orders-down", fireAt, time.Time{}, "down")
	if err := json.Unmarshal(rawBatch, &batchPayload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if _, err := ingestion.IngestAlertmanagerWebhook(ctx, target, batchPayload, "req-retry-1"); err != nil {
		t.Fatalf("ingest firing event: %v", err)
	}

	sink := &flakyAlertSink{}
	sink.failRemaining.Store(2) // fail first 2 attempts, succeed on 3rd.
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, sink, logger)
	workerCfg := jobs.WorkerConfig{
		WorkerID:       "worker-retry-1",
		BatchSize:      10,
		PollInterval:   15 * time.Millisecond,
		LeaseDuration:  time.Second,
		JobTimeout:     5 * time.Second,
		RetryBaseDelay: 20 * time.Millisecond,
		RetryMaxDelay:  40 * time.Millisecond,
		RetryJitter:    0,
	}
	worker := jobs.NewWorker(jobsRepo, workerCfg, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)
	worker.SetDeadLetterHook(processor.HandleDeadLetter)

	// Run 3 process iterations honoring backoff.
	for i := 0; i < 3; i++ {
		if _, err := worker.ProcessOnce(ctx); err != nil {
			t.Fatalf("ProcessOnce %d: %v", i, err)
		}
		if i < 2 {
			time.Sleep(50 * time.Millisecond)
		}
	}

	completedJobs, err := jobsRepo.ListJobsByOrg(ctx, org.ID, jobs.StatusCompleted, 10, 0)
	if err != nil || len(completedJobs) != 1 || completedJobs[0].Attempts != 3 {
		t.Fatalf("expected 1 completed job after 3 attempts, got %+v err=%v", completedJobs, err)
	}
	outboxItems, err := jobsRepo.ListOutboxByOrg(ctx, org.ID, 10)
	if err != nil || len(outboxItems) != 1 || outboxItems[0].Status != "published" {
		t.Fatalf("expected published outbox event, got %+v err=%v", outboxItems, err)
	}

	// Dead-letter path and controlled replay.
	resolvedAt := fireAt.Add(3 * time.Minute)
	var resolvedPayload alerts.AlertmanagerWebhookPayload
	rawRes := makeAlertmanagerJSON(t, "resolved", "DemoServiceDown", "orders-service", "critical", "fp-orders-down", fireAt, resolvedAt, "up")
	if err := json.Unmarshal(rawRes, &resolvedPayload); err != nil {
		t.Fatalf("unmarshal resolved payload: %v", err)
	}
	if _, err := ingestion.IngestAlertmanagerWebhook(ctx, target, resolvedPayload, "req-dlq-1"); err != nil {
		t.Fatalf("ingest resolved event: %v", err)
	}

	// Reduce max_attempts on that pending job to 2 for deterministic fast DLQ verification.
	pendingJobs, err := jobsRepo.ListJobsByOrg(ctx, org.ID, jobs.StatusPending, 10, 0)
	if err != nil || len(pendingJobs) != 1 {
		t.Fatalf("expected 1 pending job for resolved alert, got %+v err=%v", pendingJobs, err)
	}
	dlqJobID := pendingJobs[0].ID
	if _, err := pool.Exec(ctx, `UPDATE jobs SET max_attempts = 2 WHERE id = $1`, dlqJobID); err != nil {
		t.Fatalf("update max_attempts: %v", err)
	}

	sink.alwaysFail.Store(true)
	for i := 0; i < 2; i++ {
		if _, err := worker.ProcessOnce(ctx); err != nil {
			t.Fatalf("DLQ ProcessOnce %d: %v", i, err)
		}
		if i == 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}

	dlqJobs, err := jobsRepo.ListJobsByOrg(ctx, org.ID, jobs.StatusDeadLetter, 10, 0)
	if err != nil || len(dlqJobs) != 1 || dlqJobs[0].ID != dlqJobID {
		t.Fatalf("expected 1 dead-letter job %s, got %+v err=%v", dlqJobID, dlqJobs, err)
	}
	if strings.Contains(dlqJobs[0].LastError, "super-secret-sink-val") {
		t.Fatalf("raw secret leaked into jobs.last_error: %q", dlqJobs[0].LastError)
	}
	outboxAll, _ := jobsRepo.ListOutboxByOrg(ctx, org.ID, 10)
	if len(outboxAll) != 2 || outboxAll[1].Status != "failed" {
		t.Fatalf("expected 2nd outbox event in failed status, got %+v", outboxAll)
	}

	// Requeue dead-letter job once downstream recovers.
	sink.alwaysFail.Store(false)
	sink.failRemaining.Store(0)
	if err := jobsRepo.RequeueDeadLetterJob(ctx, org.ID, dlqJobID); err != nil {
		t.Fatalf("RequeueDeadLetterJob: %v", err)
	}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce after requeue: %v", err)
	}
	requeued, err := jobsRepo.GetJobByID(ctx, org.ID, dlqJobID)
	if err != nil || requeued.Status != jobs.StatusCompleted {
		t.Fatalf("expected requeued job completed, got %+v err=%v", requeued, err)
	}

	// Worker crash & restart recovery test: Worker A leases a job and dies; Worker B recovers after lease expires.
	lateFireAt := fireAt.Add(10 * time.Minute)
	var crashPayload alerts.AlertmanagerWebhookPayload
	rawCrash := makeAlertmanagerJSON(t, "firing", "DemoServiceDown", "orders-service", "critical", "fp-orders-crash", lateFireAt, time.Time{}, "worker crash test")
	_ = json.Unmarshal(rawCrash, &crashPayload)
	if _, err := ingestion.IngestAlertmanagerWebhook(ctx, target, crashPayload, "req-crash-1"); err != nil {
		t.Fatalf("ingest crash recovery event: %v", err)
	}

	claimed, err := jobsRepo.ClaimBatch(ctx, "crashed-worker-a", 5, 60*time.Millisecond)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("expected crashed worker A to claim 1 job, got %d err=%v", len(claimed), err)
	}
	crashJobID := claimed[0].ID

	// Simulate crash: wait past 60ms lease without calling Complete/Fail, then run Worker B.
	time.Sleep(110 * time.Millisecond)
	workerB := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{WorkerID: "recovered-worker-b", BatchSize: 5}, logger)
	workerB.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)
	processed, err := workerB.ProcessOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("expected recovered worker B to reclaim and process 1 job, got processed=%d err=%v", processed, err)
	}

	recoveredJob, err := jobsRepo.GetJobByID(ctx, org.ID, crashJobID)
	if err != nil || recoveredJob.Status != jobs.StatusCompleted {
		t.Fatalf("expected reclaimed job completed, got %+v err=%v", recoveredJob, err)
	}

	// Ensure sink observed both firing and resolved transitions cleanly.
	if len(sink.seenStatuses) < 3 {
		t.Fatalf("expected sink to process firing/resolved/crash transitions, got %v", sink.seenStatuses)
	}

	// Verify dead-letter audit record exists.
	audits, err := auditRepo.ListByOrganization(ctx, org.ID, 50, 0)
	if err != nil {
		t.Fatalf("list audits: %v", err)
	}
	foundDLQAudit := false
	for _, a := range audits {
		if a.Action == "alert.processing_dead_letter" && a.Outcome == "failure" {
			foundDLQAudit = true
			break
		}
	}
	if !foundDLQAudit {
		t.Fatal("expected alert.processing_dead_letter audit record")
	}
}
