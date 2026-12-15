//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func explainPlanLines(ctx context.Context, pool *pgxpool.Pool, query string, args ...any) ([]string, error) {
	rows, err := pool.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, rows.Err()
}

func percentileDuration(samples []time.Duration, pct float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(float64(len(sorted)-1) * pct)
	return sorted[idx]
}

func TestIncidentQueryIndexBaselineVsOptimized(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Roll back to version 13 (pre-CP23 indexes) to measure true baseline on identical data.
	if err := database.MigrateDownTo(ctx, pool, 13); err != nil {
		t.Fatalf("MigrateDownTo(13): %v", err)
	}

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "perf-org-a", "Perf Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	// Bulk-seed 6,000 realistic incidents across statuses/severities for orgA so planner chooses index scans over seq scans.
	const totalRows = 6000
	if _, err := pool.Exec(ctx, `
		INSERT INTO incidents (
			id, organization_id, service_id, incident_number, title, description,
			status, severity, opened_at, created_at, updated_at
		)
		SELECT
			gen_random_uuid(),
			$1,
			CASE WHEN g % 3 = 0 THEN $2::uuid ELSE NULL END,
			g,
			'Perf incident #' || g,
			'Seeded load measurement incident',
			(ARRAY['open','acknowledged','investigating','resolved','closed'])[1 + (g % 5)],
			(ARRAY['critical','high','medium','low','informational'])[1 + (g % 5)],
			NOW() - (g || ' seconds')::interval,
			NOW(),
			NOW()
		FROM generate_series(1, $3) AS g
	`, orgA.ID, svcA.ID, totalRows); err != nil {
		t.Fatalf("bulk seed incidents: %v", err)
	}
	if _, err := pool.Exec(ctx, `ANALYZE incidents`); err != nil {
		t.Fatalf("analyze baseline incidents: %v", err)
	}

	const listSQL = `
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1
		ORDER BY opened_at DESC
		LIMIT $2 OFFSET $3
	`

	// Force repeatable baseline measurements before CP-23 indexes exist.
	basePlan, err := explainPlanLines(ctx, pool, listSQL, orgA.ID, 50, 0)
	if err != nil {
		t.Fatalf("baseline EXPLAIN: %v", err)
	}
	baseSamples := make([]time.Duration, 0, 40)
	for i := 0; i < 40; i++ {
		start := time.Now()
		items, qErr := incRepo.ListIncidents(ctx, orgA.ID, 50, 0)
		baseSamples = append(baseSamples, time.Since(start))
		if qErr != nil || len(items) != 50 {
			t.Fatalf("baseline ListIncidents failed: len=%d err=%v", len(items), qErr)
		}
	}

	// Apply CP-23 performance index migration and re-analyze.
	if err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("MigrateUp CP-23: %v", err)
	}
	if _, err := pool.Exec(ctx, `ANALYZE incidents`); err != nil {
		t.Fatalf("analyze indexed incidents: %v", err)
	}

	optPlan, err := explainPlanLines(ctx, pool, listSQL, orgA.ID, 50, 0)
	if err != nil {
		t.Fatalf("optimized EXPLAIN: %v", err)
	}
	optSamples := make([]time.Duration, 0, 40)
	for i := 0; i < 40; i++ {
		start := time.Now()
		items, qErr := incRepo.ListIncidents(ctx, orgA.ID, 50, 0)
		optSamples = append(optSamples, time.Since(start))
		if qErr != nil || len(items) != 50 {
			t.Fatalf("optimized ListIncidents failed: len=%d err=%v", len(items), qErr)
		}
	}

	// Verify filtered query with service_id works accurately too.
	svcFiltered, err := incRepo.ListIncidentsFiltered(ctx, orgA.ID, incidents.IncidentFilter{
		ServiceID: &svcA.ID,
		Limit:     25,
	})
	if err != nil || len(svcFiltered) != 25 {
		t.Fatalf("filtered service query expected 25 rows, got %d err=%v", len(svcFiltered), err)
	}

	optJoined := strings.Join(optPlan, "\n")
	if !strings.Contains(optJoined, "idx_incidents_org_opened_desc") {
		t.Fatalf("expected planner to use idx_incidents_org_opened_desc, got plan:\n%s", optJoined)
	}

	baseJoined := strings.Join(basePlan, "\n")
	baseP50 := percentileDuration(baseSamples, 0.50)
	baseP95 := percentileDuration(baseSamples, 0.95)
	optP50 := percentileDuration(optSamples, 0.50)
	optP95 := percentileDuration(optSamples, 0.95)

	t.Logf("INCIDENT_LIST_BENCHMARK rows=%d base_p50=%s base_p95=%s opt_p50=%s opt_p95=%s",
		totalRows, baseP50, baseP95, optP50, optP95)
	t.Logf("BASELINE_PLAN:\n%s", baseJoined)
	t.Logf("OPTIMIZED_PLAN:\n%s", optJoined)

	// Sanity check zero cross-tenant leakage for random org.
	otherItems, err := incRepo.ListIncidents(ctx, uuid.New(), 50, 0)
	if err != nil || len(otherItems) != 0 {
		t.Fatalf("expected 0 incidents for unrelated org, got %d err=%v", len(otherItems), err)
	}
	_ = fmt.Sprintf("verified %s", optP95)
}

func TestWebhookBurstLoadAndSoakResilience(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("warn", "test", io.Discard)

	org, err := orgsRepo.CreateOrganization(ctx, "soak-org", "Soak Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	admin, _ := orgsRepo.CreateUser(ctx, "soak-admin@example.com", "Soak Admin", nil)
	_, _ = orgsRepo.AddMembership(ctx, org.ID, admin.ID, organizations.RoleAdmin, "active")
	_, _ = svcRepo.CreateService(ctx, org.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})

	webhookSecret := "cp23-load-soak-webhook-secret-32"
	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-cp23-soak-local-secret-32c"
		case "WEBHOOK_SHARED_SECRET":
			return webhookSecret
		case "WEBHOOK_RATE_LIMIT_RPS":
			return "2000"
		case "WEBHOOK_RATE_LIMIT_BURST":
			return "2000"
		case "INGESTION_MAX_PENDING_JOBS":
			return "1000"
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

	grouping := incidents.NewGroupingService(pool, incRepo, auditRepo, incidents.DefaultGroupingConfig(), logger)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertSinkFunc(func(ctx context.Context, ev alerts.AlertEvent) error {
		_, gErr := grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
			AlertEventID: ev.ID, OrganizationID: ev.OrganizationID, ServiceID: ev.ServiceID,
			Fingerprint: ev.Fingerprint, Status: ev.Status, Severity: ev.Severity,
			Title: ev.Title, Labels: ev.Labels, Annotations: ev.Annotations, SourceTimestamp: ev.SourceTimestamp,
		})
		return gErr
	}), logger)

	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{
		WorkerID: "soak-worker-1", BatchSize: 50, PollInterval: 5 * time.Millisecond,
		LeaseDuration: 5 * time.Second, JobTimeout: 10 * time.Second,
		RetryBaseDelay: 20 * time.Millisecond, RetryMaxDelay: 200 * time.Millisecond,
	}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)

	// Start concurrent worker loop for Phase A sustained load.
	workerCtx, stopWorker := context.WithCancel(ctx)
	var workerWG sync.WaitGroup
	workerWG.Add(1)
	go func() {
		defer workerWG.Done()
		for workerCtx.Err() == nil {
			n, _ := worker.ProcessOnce(workerCtx)
			if n == 0 {
				select {
				case <-workerCtx.Done():
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
	}()

	const batches = 25
	const alertsPerBatch = 20
	const totalEvents = batches * alertsPerBatch
	baseTS := time.Now().UTC()

	buildBatchPayload := func(batchIdx int, ts time.Time) []byte {
		items := make([]map[string]any, 0, alertsPerBatch)
		for j := 0; j < alertsPerBatch; j++ {
			fp := fmt.Sprintf("fp-soak-%02d-%02d", batchIdx, j)
			items = append(items, map[string]any{
				"status": "firing",
				"labels": map[string]string{
					"alertname":                   fmt.Sprintf("SoakSignal%d", j%5),
					"service_name":                "checkout-api",
					"deployment_environment_name": "demo",
					"severity":                    "medium",
				},
				"annotations": map[string]string{"summary": "Soak batch alert " + fp},
				"startsAt":    ts.Format(time.RFC3339),
				"fingerprint": fp,
			})
		}
		raw, _ := json.Marshal(map[string]any{
			"version": "4",
			"status":  "firing",
			"alerts":  items,
		})
		return raw
	}

	// Phase A: Send 500 alerts (25 concurrent batches x 20 alerts) across 4 client workers.
	var acceptedTotal atomic.Int64
	var latMu sync.Mutex
	latencies := make([]time.Duration, 0, batches)

	batchCh := make(chan int, batches)
	for b := 0; b < batches; b++ {
		batchCh <- b
	}
	close(batchCh)

	phaseAStart := time.Now()
	var clientWG sync.WaitGroup
	for c := 0; c < 4; c++ {
		clientWG.Add(1)
		go func() {
			defer clientWG.Done()
			for bIdx := range batchCh {
				ts := baseTS.Add(time.Duration(bIdx) * time.Millisecond)
				body := buildBatchPayload(bIdx, ts)
				t0 := time.Now()
				resp := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, time.Now().UTC(), org.ID.String(), "", body)
				dt := time.Since(t0)
				respBytes, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusAccepted {
					t.Errorf("batch %d unexpected status %d: %s", bIdx, resp.StatusCode, string(respBytes))
					continue
				}
				var res alerts.WebhookIngestResult
				_ = json.Unmarshal(respBytes, &res)
				acceptedTotal.Add(int64(res.Accepted))
				latMu.Lock()
				latencies = append(latencies, dt)
				latMu.Unlock()
			}
		}()
	}
	clientWG.Wait()
	phaseADuration := time.Since(phaseAStart)

	if acceptedTotal.Load() != totalEvents {
		stopWorker()
		workerWG.Wait()
		t.Fatalf("expected %d accepted events, got %d", totalEvents, acceptedTotal.Load())
	}

	// Wait until worker drains all queued jobs cleanly.
	drainDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(drainDeadline) {
		st, _ := jobsRepo.QueueDepthStats(ctx)
		if st.Pending == 0 && st.Leased == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	stopWorker()
	workerWG.Wait()

	var alertRowCount, completedJobs int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM alert_events WHERE organization_id = $1`, org.ID).Scan(&alertRowCount)
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE organization_id = $1 AND status = 'completed'`, org.ID).Scan(&completedJobs)
	if alertRowCount != totalEvents || completedJobs != totalEvents {
		t.Fatalf("expected %d alerts and %d completed jobs, got alerts=%d jobs=%d", totalEvents, totalEvents, alertRowCount, completedJobs)
	}

	// Replay duplicate batches (idempotency verification under load): expect deduplicated == 100, accepted == 0.
	var replayDedup int
	for b := 0; b < 5; b++ {
		body := buildBatchPayload(b, baseTS.Add(time.Duration(b)*time.Millisecond))
		resp := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, time.Now().UTC(), org.ID.String(), "", body)
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var res alerts.WebhookIngestResult
		_ = json.Unmarshal(respBytes, &res)
		replayDedup += res.Deduplicated
	}
	if replayDedup != 100 {
		t.Fatalf("expected 100 deduplicated events on replay, got %d", replayDedup)
	}

	// Phase B: Pause worker & verify observable backpressure triggers cleanly once pending queue reaches 1000.
	if _, err := pool.Exec(ctx, `
		INSERT INTO jobs (id, organization_id, job_type, status)
		SELECT gen_random_uuid(), $1, 'alert_event.process', 'pending'
		FROM generate_series(1, 1000)
	`, org.ID); err != nil {
		t.Fatalf("saturate pending queue: %v", err)
	}
	overCapBody := buildBatchPayload(99, baseTS.Add(time.Minute))
	bpResp := sendSignedWebhook(t, client, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, time.Now().UTC(), org.ID.String(), "", overCapBody)
	_ = bpResp.Body.Close()
	if bpResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 backpressure rejection when queue>=1000, got %d", bpResp.StatusCode)
	}

	tokAdmin, _ := devAuth.IssueToken("sub-soak-admin", "soak-admin@example.com", "Soak Admin", time.Hour)
	opResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/ops/metrics", tokAdmin, org.ID.String(), nil)
	opBytes, _ := io.ReadAll(opResp.Body)
	_ = opResp.Body.Close()
	if opResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ops/metrics expected 200, got %d", opResp.StatusCode)
	}

	latP50 := percentileDuration(latencies, 0.50)
	latP95 := percentileDuration(latencies, 0.95)
	throughput := float64(totalEvents) / phaseADuration.Seconds()
	t.Logf("LOAD_SOAK_REPORT batches=%d events=%d duration=%s throughput=%.1f_events_per_sec batch_p50=%s batch_p95=%s replay_deduplicated=%d ops_metrics=%s",
		batches, totalEvents, phaseADuration.Round(time.Millisecond), throughput, latP50, latP95, replayDedup, strings.TrimSpace(string(opBytes)))
}
