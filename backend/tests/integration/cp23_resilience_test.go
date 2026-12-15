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
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ops"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
)

func TestRetentionArchivalPreservesProtectedRecordsIntegration(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	org, _ := orgsRepo.CreateOrganization(ctx, "ret-org", "Retention Org")
	admin, _ := orgsRepo.CreateUser(ctx, "ret-admin@example.com", "Ret Admin", nil)
	resp, _ := orgsRepo.CreateUser(ctx, "ret-resp@example.com", "Ret Responder", nil)
	_, _ = orgsRepo.AddMembership(ctx, org.ID, admin.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, org.ID, resp.ID, organizations.RoleResponder, "active")

	svc, _ := svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug: "payments-api", Name: "Payments API", Environment: "demo", Tier: "high",
	})

	// Seed protected immutable audit event & incidents + mixed-age alerts.
	if _, err := auditRepo.Append(ctx, audit.AppendParams{
		OrganizationID: org.ID, ActorUserID: &admin.ID, ActorType: "user",
		Action: "org.seeded", ResourceType: "organization", ResourceID: org.ID.String(), Outcome: "success",
	}); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}

	now := time.Now().UTC()
	agedTS := now.AddDate(0, 0, -120)
	freshTS := now.Add(-2 * time.Hour)

	var openInc, closedInc incidents.Incident
	var alertOpenLinked, alertClosedLinked, alertUnlinkedAged uuid.UUID

	tx, _ := pool.Begin(ctx)
	openInc, err := incRepo.CreateIncidentTx(ctx, tx, org.ID, incidents.CreateIncidentParams{
		ServiceID: &svc.ID, Title: "Protected open incident", Severity: incidents.SeverityHigh, OpenedAt: agedTS,
	})
	if err != nil {
		t.Fatalf("create open incident: %v", err)
	}
	closedInc, err = incRepo.CreateIncidentTx(ctx, tx, org.ID, incidents.CreateIncidentParams{
		ServiceID: &svc.ID, Title: "Historical closed incident", Severity: incidents.SeverityLow, OpenedAt: agedTS,
	})
	if err != nil {
		t.Fatalf("create closed incident: %v", err)
	}
	_, _ = tx.Exec(ctx, `UPDATE incidents SET status = 'closed', resolved_at = $2, closed_at = $2 WHERE id = $1`, closedInc.ID, agedTS.Add(time.Hour))

	evOpen, _, _ := alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
		ServiceID: &svc.ID, Fingerprint: "fp-ret-open", DedupKey: "dd-ret-open",
		Status: "firing", Severity: "high", Title: "Protected open alert", SourceTimestamp: agedTS,
	})
	evClosed, _, _ := alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
		ServiceID: &svc.ID, Fingerprint: "fp-ret-closed", DedupKey: "dd-ret-closed",
		Status: "resolved", Severity: "low", Title: "Closed incident aged alert", SourceTimestamp: agedTS,
	})
	evUnlinked, _, _ := alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
		ServiceID: &svc.ID, Fingerprint: "fp-ret-unlinked", DedupKey: "dd-ret-unlinked",
		Status: "resolved", Severity: "low", Title: "Unlinked aged alert", SourceTimestamp: agedTS,
	})
	evFresh, _, _ := alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
		ServiceID: &svc.ID, Fingerprint: "fp-ret-fresh", DedupKey: "dd-ret-fresh",
		Status: "firing", Severity: "medium", Title: "Recent alert", SourceTimestamp: freshTS,
	})
	alertOpenLinked, alertClosedLinked, alertUnlinkedAged = evOpen.ID, evClosed.ID, evUnlinked.ID

	_ = incRepo.LinkAlertTx(ctx, tx, org.ID, openInc.ID, alertOpenLinked)
	_ = incRepo.LinkAlertTx(ctx, tx, org.ID, closedInc.ID, alertClosedLinked)
	_ = tx.Commit(ctx)

	// Age ingested_at on the 3 old alerts cleanly.
	_, _ = pool.Exec(ctx, `UPDATE alert_events SET ingested_at = $2 WHERE id = ANY($1)`, []uuid.UUID{alertOpenLinked, alertClosedLinked, alertUnlinkedAged}, agedTS)

	// Seed expired idempotency_record, aged published outbox_event, aged completed job, pending job, dead_letter job, and aged sent notification delivery.
	_, _ = pool.Exec(ctx, `INSERT INTO idempotency_records (id, organization_id, scope, idempotency_key, request_hash, response_status, expires_at) VALUES (gen_random_uuid(), $1, 'webhook', 'expired-k', 'hash', 202, $2)`, org.ID, now.Add(-time.Hour))
	_, _ = pool.Exec(ctx, `INSERT INTO outbox_events (id, organization_id, aggregate_type, aggregate_id, event_type, status, created_at, published_at) VALUES (gen_random_uuid(), $1, 'alert_event', gen_random_uuid(), 'alert_event.ingested', 'published', $2, $2)`, org.ID, agedTS)
	_, _ = pool.Exec(ctx, `INSERT INTO jobs (id, organization_id, job_type, status, completed_at, updated_at) VALUES (gen_random_uuid(), $1, 'alert_event.process', 'completed', $2, $2)`, org.ID, now.AddDate(0, 0, -20))
	_, _ = pool.Exec(ctx, `INSERT INTO jobs (id, organization_id, job_type, status) VALUES (gen_random_uuid(), $1, 'alert_event.process', 'pending')`, org.ID)
	_, _ = pool.Exec(ctx, `INSERT INTO jobs (id, organization_id, job_type, status, last_error) VALUES (gen_random_uuid(), $1, 'alert_event.process', 'dead_letter', 'simulated error')`, org.ID)

	var destID uuid.UUID
	_ = pool.QueryRow(ctx, `INSERT INTO notification_destinations (organization_id, name, channel, target_config) VALUES ($1, 'ret-email', 'email', '{"to":"oncall@example.com"}'::jsonb) RETURNING id`, org.ID).Scan(&destID)
	_, _ = pool.Exec(ctx, `INSERT INTO notification_deliveries (id, organization_id, incident_id, destination_id, event_type, dedup_key, status, subject, sent_at, updated_at) VALUES (gen_random_uuid(), $1, $2, $3, 'opened', 'deliv-aged', 'sent', 'old', $4, $4)`, org.ID, closedInc.ID, destID, agedTS)

	cfg, _ := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-cp23-local-dev-secret-32c"
		case "WEBHOOK_SHARED_SECRET":
			return "integration-cp23-webhook-secret-32c"
		default:
			return ""
		}
	})
	authn, _ := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	devAuth := authn.(*auth.LocalDevAuthenticator)

	srv := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfg, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srv.Close()
	client := srv.Client()

	tokAdmin, _ := devAuth.IssueToken("sub-ret-admin", "ret-admin@example.com", "Ret Admin", time.Hour)
	tokResp, _ := devAuth.IssueToken("sub-ret-resp", "ret-resp@example.com", "Ret Responder", time.Hour)

	runURL := srv.URL + "/api/v1/ops/retention/run"
	if r := doAuthRequest(t, client, http.MethodPost, runURL, tokResp, org.ID.String(), map[string]any{"dry_run": true}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST retention/run expected 403, got %d", r.StatusCode)
	}

	// Dry run must NOT delete anything.
	dryResp := doAuthRequest(t, client, http.MethodPost, runURL, tokAdmin, org.ID.String(), map[string]any{"dry_run": true})
	dryBytes, _ := io.ReadAll(dryResp.Body)
	_ = dryResp.Body.Close()
	if dryResp.StatusCode != http.StatusOK {
		t.Fatalf("dry-run POST retention/run expected 200, got %d: %s", dryResp.StatusCode, string(dryBytes))
	}
	var dryRep ops.RetentionReport
	_ = json.Unmarshal(dryBytes, &dryRep)
	if !dryRep.DryRun || dryRep.TotalDeleted != 0 || dryRep.TotalProtectedSkipped != 1 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// Execute real pass.
	liveResp := doAuthRequest(t, client, http.MethodPost, runURL, tokAdmin, org.ID.String(), map[string]any{"dry_run": false})
	liveBytes, _ := io.ReadAll(liveResp.Body)
	_ = liveResp.Body.Close()
	if liveResp.StatusCode != http.StatusOK {
		t.Fatalf("live POST retention/run expected 200, got %d: %s", liveResp.StatusCode, string(liveBytes))
	}
	var liveRep ops.RetentionReport
	_ = json.Unmarshal(liveBytes, &liveRep)
	if liveRep.TotalDeleted != 6 || liveRep.TotalProtectedSkipped != 1 {
		t.Fatalf("expected 6 deleted & 1 protected skipped, got %+v", liveRep)
	}

	// Verify protected records untouched.
	var auditCnt, incCnt, protectedJobCnt, remainingAlerts int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE organization_id = $1`, org.ID).Scan(&auditCnt)
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM incidents WHERE organization_id = $1`, org.ID).Scan(&incCnt)
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE organization_id = $1 AND status IN ('pending','dead_letter')`, org.ID).Scan(&protectedJobCnt)
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM alert_events WHERE organization_id = $1`, org.ID).Scan(&remainingAlerts)

	if auditCnt < 2 || incCnt != 2 || protectedJobCnt != 2 || remainingAlerts != 2 {
		t.Fatalf("protected records violated: audit=%d inc=%d jobs=%d alerts=%d", auditCnt, incCnt, protectedJobCnt, remainingAlerts)
	}
	var openAlertPresent, freshAlertPresent bool
	_ = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM alert_events WHERE id = $1), EXISTS(SELECT 1 FROM alert_events WHERE id = $2)`, alertOpenLinked, evFresh.ID).Scan(&openAlertPresent, &freshAlertPresent)
	if !openAlertPresent || !freshAlertPresent {
		t.Fatalf("expected protected open-linked alert (%t) and fresh alert (%t) to remain intact", openAlertPresent, freshAlertPresent)
	}

	// Verify archives recorded cleanly.
	archResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/ops/retention/archives", tokAdmin, org.ID.String(), nil)
	archBytes, _ := io.ReadAll(archResp.Body)
	_ = archResp.Body.Close()
	if archResp.StatusCode != http.StatusOK {
		t.Fatalf("GET retention/archives expected 200, got %d: %s", archResp.StatusCode, string(archBytes))
	}
}

func TestWorkerCrashLeaseRecoveryAndBackpressureIntegration(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	org, _ := orgsRepo.CreateOrganization(ctx, "crash-org", "Crash Org")
	admin, _ := orgsRepo.CreateUser(ctx, "crash-admin@example.com", "Crash Admin", nil)
	_, _ = orgsRepo.AddMembership(ctx, org.ID, admin.ID, organizations.RoleAdmin, "active")
	_, _ = svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "high",
	})

	// Part 1: Simulate Worker-1 crashing mid-lease, and Worker-2 recovering cleanly after lease expiry.
	ingestion := alerts.NewIngestionService(pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
	now := time.Now().UTC()
	payload := alerts.AlertmanagerWebhookPayload{
		Version: "4",
		Status:  "firing",
		Alerts: []alerts.AlertmanagerAlert{{
			Status: "firing",
			Labels: map[string]string{
				"alertname": "WorkerCrashSignal", "service_name": "checkout-api",
				"deployment_environment_name": "demo", "severity": "high",
			},
			Annotations: map[string]string{"summary": "Worker crash drill"},
			StartsAt:    now,
			Fingerprint: "fp-crash-drill-1",
		}},
	}
	if _, err := ingestion.IngestAlertmanagerWebhook(ctx, alerts.WebhookTarget{OrganizationID: org.ID}, payload, "req-crash-1"); err != nil {
		t.Fatalf("ingest crash drill alert: %v", err)
	}

	claimed1, err := jobsRepo.ClaimBatch(ctx, "crashed-worker-1", 1, 250*time.Millisecond)
	if err != nil || len(claimed1) != 1 {
		t.Fatalf("Worker-1 expected 1 claimed job, got %d err=%v", len(claimed1), err)
	}

	// Worker-2 must NOT steal active lease before expiration.
	earlyClaim, err := jobsRepo.ClaimBatch(ctx, "healthy-worker-2", 5, time.Second)
	if err != nil || len(earlyClaim) != 0 {
		t.Fatalf("expected 0 jobs while Worker-1 lease is active, got %d err=%v", len(earlyClaim), err)
	}

	// Wait for lease expiration, then run Worker-2 ProcessOnce cleanly.
	time.Sleep(350 * time.Millisecond)

	grouping := incidents.NewGroupingService(pool, incRepo, auditRepo, incidents.DefaultGroupingConfig(), logger)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertSinkFunc(func(ctx context.Context, ev alerts.AlertEvent) error {
		_, gErr := grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
			AlertEventID: ev.ID, OrganizationID: ev.OrganizationID, ServiceID: ev.ServiceID,
			Fingerprint: ev.Fingerprint, Status: ev.Status, Severity: ev.Severity,
			Title: ev.Title, Labels: ev.Labels, Annotations: ev.Annotations, SourceTimestamp: ev.SourceTimestamp,
		})
		return gErr
	}), logger)

	worker2 := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{
		WorkerID: "healthy-worker-2", BatchSize: 5, PollInterval: 10 * time.Millisecond,
		LeaseDuration: time.Second, JobTimeout: 5 * time.Second, RetryBaseDelay: 10 * time.Millisecond, RetryMaxDelay: 20 * time.Millisecond,
	}, logger)
	worker2.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)

	processed, err := worker2.ProcessOnce(ctx)
	if err != nil || processed != 1 {
		t.Fatalf("expected Worker-2 to recover and process 1 expired-lease job, got processed=%d err=%v", processed, err)
	}

	incs, err := incRepo.ListIncidents(ctx, org.ID, 10, 0)
	if err != nil || len(incs) != 1 {
		t.Fatalf("expected exactly 1 incident created after crash recovery, got %d err=%v", len(incs), err)
	}

	// Part 2: HTTP webhook backpressure & observable metrics endpoint (/api/v1/ops/metrics).
	webhookSecret := "cp23-backpressure-webhook-secret-32"
	cfg, _ := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-cp23-bp-local-secret-32c"
		case "WEBHOOK_SHARED_SECRET":
			return webhookSecret
		case "INGESTION_MAX_PENDING_JOBS":
			return "2"
		default:
			return ""
		}
	})
	authn, _ := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	devAuth := authn.(*auth.LocalDevAuthenticator)

	srv := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfg, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srv.Close()
	client := srv.Client()

	// Seed 2 pending jobs to saturate INGESTION_MAX_PENDING_JOBS=2.
	_, _ = pool.Exec(ctx, `INSERT INTO jobs (id, organization_id, job_type, status) VALUES (gen_random_uuid(), $1, 'alert_event.process', 'pending'), (gen_random_uuid(), $1, 'alert_event.process', 'pending')`, org.ID)

	rawHook := makeAlertmanagerJSON(t, "firing", "BackpressureTest", "checkout-api", "medium", "fp-bp-reject", now, time.Time{}, "overload")
	respHook := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, now, org.ID.String(), "", rawHook)
	_ = respHook.Body.Close()
	if respHook.StatusCode != http.StatusServiceUnavailable || respHook.Header.Get("Retry-After") != "5" {
		t.Fatalf("expected HTTP 503 + Retry-After=5 under queue saturation, got status=%d retry=%q", respHook.StatusCode, respHook.Header.Get("Retry-After"))
	}

	tokAdmin, _ := devAuth.IssueToken("sub-crash-admin", "crash-admin@example.com", "Crash Admin", time.Hour)
	metricsResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/ops/metrics", tokAdmin, org.ID.String(), nil)
	metricsBytes, _ := io.ReadAll(metricsResp.Body)
	_ = metricsResp.Body.Close()
	if metricsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ops/metrics expected 200, got %d", metricsResp.StatusCode)
	}
	var snapshot struct {
		BackpressureActive bool `json:"backpressure_active"`
		Ingestion          struct {
			BackpressureRejectedTotal int64 `json:"backpressure_rejected_total"`
		} `json:"ingestion"`
		JobQueue struct {
			Pending int64 `json:"pending"`
		} `json:"job_queue"`
	}
	_ = json.Unmarshal(metricsBytes, &snapshot)
	if !snapshot.BackpressureActive || snapshot.Ingestion.BackpressureRejectedTotal < 1 || snapshot.JobQueue.Pending < 2 {
		t.Fatalf("unexpected observable backpressure snapshot: %+v", snapshot)
	}
}
