//go:build integration

package integration_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIsolatedTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	baseDSN := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if baseDSN == "" {
		t.Fatal("TEST_DATABASE_URL must be set when running integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adminPool, err := database.OpenPool(ctx, baseDSN, database.DefaultPoolOptions())
	if err != nil {
		t.Fatalf("connect admin test database: %v", err)
	}

	dbName := "incidentiq_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %s`, pgx.Identifier{dbName}.Sanitize())); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated test database %s: %v", dbName, err)
	}

	u, err := url.Parse(baseDSN)
	if err != nil {
		adminPool.Close()
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	u.Path = "/" + dbName

	testPool, err := database.OpenPool(ctx, u.String(), database.DefaultPoolOptions())
	if err != nil {
		_, _ = adminPool.Exec(context.Background(), fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, pgx.Identifier{dbName}.Sanitize()))
		adminPool.Close()
		t.Fatalf("connect isolated test database %s: %v", dbName, err)
	}

	t.Cleanup(func() {
		testPool.Close()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_, _ = adminPool.Exec(dropCtx, fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, pgx.Identifier{dbName}.Sanitize()))
		adminPool.Close()
	})

	return testPool
}

func openMigratedTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := openIsolatedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	return pool
}

func TestMigrationsRoundTripOnEmptyDatabase(t *testing.T) {
	pool := openIsolatedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("initial MigrateUp failed: %v", err)
	}

	statuses, err := database.MigrationStatus(ctx, pool)
	if err != nil {
		t.Fatalf("MigrationStatus failed: %v", err)
	}
	if len(statuses) != 15 {
		t.Fatalf("expected 15 migrations, got %d", len(statuses))
	}
	for _, st := range statuses {
		if st.State != "applied" {
			t.Fatalf("expected migration %d (%s) applied, got %q", st.Version, st.Source, st.State)
		}
	}

	expectedTables := []string{
		"organizations", "users", "organization_memberships", "services", "service_dependencies",
		"alert_sources", "alert_events", "incidents", "incident_groups", "incident_alerts",
		"incident_timeline_events", "audit_events", "idempotency_records", "outbox_events", "jobs",
		"deployments", "incident_correlations", "evidence_items", "incident_investigations",
		"incident_postmortems", "notification_destinations", "notification_deliveries",
		"escalation_policies", "notification_preferences", "slo_definitions",
		"maintenance_windows", "alert_inhibition_rules", "alert_suppressions",
		"incident_templates", "incident_action_items", "telemetry_connection_profiles",
		"retention_archive_batches",
	}
	for _, tbl := range expectedTables {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+tbl).Scan(&exists); err != nil {
			t.Fatalf("check table %s: %v", tbl, err)
		}
		if !exists {
			t.Fatalf("expected table %s to exist after MigrateUp", tbl)
		}
	}

	if err := database.MigrateDownTo(ctx, pool, 0); err != nil {
		t.Fatalf("MigrateDownTo(0) failed: %v", err)
	}

	var orgExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.organizations') IS NOT NULL`).Scan(&orgExists); err != nil {
		t.Fatalf("check organizations dropped: %v", err)
	}
	if orgExists {
		t.Fatal("expected organizations table to be dropped after MigrateDownTo(0)")
	}

	// Re-apply to verify clean idempotent upgrade path after rollback.
	if err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("re-MigrateUp failed: %v", err)
	}
}

func TestSchemaConstraintsAndCrossTenantForeignKeys(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "acme-alpha", "Acme Alpha")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "beta-corp", "Beta Corp")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	// Duplicate org slug -> ErrConflict.
	if _, err := orgsRepo.CreateOrganization(ctx, "acme-alpha", "Duplicate"); !errors.Is(err, database.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate org slug, got %v", err)
	}

	// Invalid org slug -> ErrConstraintViolation (CHECK).
	if _, err := orgsRepo.CreateOrganization(ctx, "Bad Slug!", "Invalid"); !errors.Is(err, database.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation on invalid slug, got %v", err)
	}

	userA, err := orgsRepo.CreateUser(ctx, "Alice@Example.com", "Alice", nil)
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	if userA.Email != "alice@example.com" {
		t.Fatalf("expected normalized lowercase email, got %q", userA.Email)
	}

	// Invalid role -> ErrConstraintViolation (CHECK).
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, userA.ID, organizations.Role("superadmin"), "active"); !errors.Is(err, database.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for invalid role, got %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, userA.ID, organizations.RoleResponder, "active"); err != nil {
		t.Fatalf("add membership: %v", err)
	}
	// Duplicate membership -> ErrConflict.
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, userA.ID, organizations.RoleAdmin, "active"); !errors.Is(err, database.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate membership, got %v", err)
	}

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "production", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}
	svcB, err := svcRepo.CreateService(ctx, orgB.ID, services.CreateServiceParams{
		Slug: "billing-api", Name: "Billing API", Environment: "production", Tier: "high",
	})
	if err != nil {
		t.Fatalf("create svcB: %v", err)
	}

	// Self-dependency rejected by CHECK constraint.
	if _, err := svcRepo.AddDependency(ctx, orgA.ID, svcA.ID, svcA.ID, "production", "declared"); !errors.Is(err, database.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for self-dependency, got %v", err)
	}

	// Cross-tenant dependency rejected by composite FK (organization_id, target_service_id).
	if _, err := svcRepo.AddDependency(ctx, orgA.ID, svcA.ID, svcB.ID, "production", "declared"); !errors.Is(err, database.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for cross-tenant dependency FK, got %v", err)
	}

	// Cross-tenant incident service FK rejected by PostgreSQL.
	incRepo := incidents.NewRepository(pool)
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		_, txErr := incRepo.CreateIncidentTx(ctx, tx, orgB.ID, incidents.CreateIncidentParams{
			ServiceID: &svcA.ID,
			Title:     "Cross-tenant service reference",
			Severity:  "high",
		})
		return txErr
	})
	if !errors.Is(err, database.ErrConstraintViolation) {
		t.Fatalf("expected ErrConstraintViolation for cross-tenant incident service FK, got %v", err)
	}

	// Invalid incident status rejected by CHECK constraint.
	_, execErr := pool.Exec(ctx, `
		INSERT INTO incidents (id, organization_id, incident_number, title, status, severity)
		VALUES ($1, $2, 99, 'bad status', 'archived', 'high')
	`, uuid.New(), orgA.ID)
	if !database.IsCheckViolation(execErr) {
		t.Fatalf("expected check violation for invalid incident status, got %v", execErr)
	}
}

func TestTenantScopingAndCrossTenantIsolation(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "tenant-a", "Tenant A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "tenant-b", "Tenant B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	userA, err := orgsRepo.CreateUser(ctx, "a@example.com", "User A", nil)
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, userA.ID, organizations.RoleOwner, "active"); err != nil {
		t.Fatalf("add membership A: %v", err)
	}

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "orders", Name: "Orders", Environment: "production",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	var alertA alerts.AlertEvent
	var incA incidents.Incident
	var jobA jobs.Job
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		var txErr error
		alertA, _, txErr = alertsRepo.RecordEventTx(ctx, tx, orgA.ID, alerts.RecordEventParams{
			ServiceID:   &svcA.ID,
			Fingerprint: "fp-orders-5xx",
			DedupKey:    "dedup-1",
			Status:      "firing",
			Severity:    "critical",
			Title:       "High 5xx rate",
		})
		if txErr != nil {
			return txErr
		}

		incA, txErr = incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
			ServiceID: &svcA.ID,
			Title:     "Orders API elevated 5xx",
			Severity:  "critical",
		})
		if txErr != nil {
			return txErr
		}

		if txErr = incRepo.LinkAlertTx(ctx, tx, orgA.ID, incA.ID, alertA.ID); txErr != nil {
			return txErr
		}
		if _, txErr = incRepo.AppendTimelineEventTx(ctx, tx, orgA.ID, incA.ID, &userA.ID, "user", "opened", "Incident opened", "req-1", nil); txErr != nil {
			return txErr
		}
		if _, txErr = auditRepo.AppendTx(ctx, tx, audit.AppendParams{
			OrganizationID: orgA.ID,
			ActorUserID:    &userA.ID,
			ActorType:      "user",
			Action:         "incident.created",
			ResourceType:   "incident",
			ResourceID:     incA.ID.String(),
			Outcome:        "success",
			RequestID:      "req-1",
		}); txErr != nil {
			return txErr
		}
		jobA, txErr = jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: orgA.ID,
			JobType:        "correlate_incident",
			Payload:        map[string]any{"incident_id": incA.ID.String()},
		})
		return txErr
	})
	if err != nil {
		t.Fatalf("seed tenant A data: %v", err)
	}

	// Cross-tenant reads from Org B MUST fail with ErrNotFound or empty results.
	if _, err := orgsRepo.GetMembership(ctx, orgB.ID, userA.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for orgB membership lookup, got %v", err)
	}
	if list, err := orgsRepo.ListMembershipsByOrg(ctx, orgB.ID); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 memberships for orgB, got len=%d err=%v", len(list), err)
	}
	if _, err := svcRepo.GetServiceByID(ctx, orgB.ID, svcA.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for orgB service lookup, got %v", err)
	}
	if list, err := svcRepo.ListServices(ctx, orgB.ID, 50, 0); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 services for orgB, got len=%d err=%v", len(list), err)
	}
	if _, err := alertsRepo.GetEventByID(ctx, orgB.ID, alertA.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for orgB alert lookup, got %v", err)
	}
	if list, err := alertsRepo.ListEventsByOrg(ctx, orgB.ID, 50, 0); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 alerts for orgB, got len=%d err=%v", len(list), err)
	}
	if _, err := incRepo.GetIncidentByID(ctx, orgB.ID, incA.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for orgB incident lookup, got %v", err)
	}
	if list, err := incRepo.ListIncidents(ctx, orgB.ID, 50, 0); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 incidents for orgB, got len=%d err=%v", len(list), err)
	}
	if tl, err := incRepo.ListTimelineEvents(ctx, orgB.ID, incA.ID); err != nil || len(tl) != 0 {
		t.Fatalf("expected 0 timeline events for orgB, got len=%d err=%v", len(tl), err)
	}
	if audits, err := auditRepo.ListByOrganization(ctx, orgB.ID, 50, 0); err != nil || len(audits) != 0 {
		t.Fatalf("expected 0 audit events for orgB, got len=%d err=%v", len(audits), err)
	}
	if _, err := jobsRepo.GetJobByID(ctx, orgB.ID, jobA.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for orgB job lookup, got %v", err)
	}

	// Same-tenant reads succeed.
	if got, err := incRepo.GetIncidentByID(ctx, orgA.ID, incA.ID); err != nil || got.IncidentNumber != 1 {
		t.Fatalf("expected orgA incident #1, got %+v err=%v", got, err)
	}
}

func TestOutboxAtomicityAndAlertIdempotency(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)

	org, err := orgsRepo.CreateOrganization(ctx, "outbox-org", "Outbox Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}

	// Rolled-back transaction must persist neither outbox nor job nor alert.
	rollbackSentinel := errors.New("abort tx")
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		ev, _, txErr := alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
			Fingerprint: "fp-1",
			DedupKey:    "k-rollback",
			Status:      "firing",
			Severity:    "high",
			Title:       "Should rollback",
		})
		if txErr != nil {
			return txErr
		}
		if _, txErr = jobsRepo.AppendOutboxTx(ctx, tx, org.ID, "alert_event", ev.ID, "alert.received", nil); txErr != nil {
			return txErr
		}
		return rollbackSentinel
	})
	if !errors.Is(err, rollbackSentinel) {
		t.Fatalf("expected rollbackSentinel, got %v", err)
	}

	if list, err := alertsRepo.ListEventsByOrg(ctx, org.ID, 50, 0); err != nil || len(list) != 0 {
		t.Fatalf("expected 0 alerts after rollback, got len=%d err=%v", len(list), err)
	}
	if outbox, err := jobsRepo.ListOutboxByOrg(ctx, org.ID, 50); err != nil || len(outbox) != 0 {
		t.Fatalf("expected 0 outbox events after rollback, got len=%d err=%v", len(outbox), err)
	}

	// Idempotent alert acceptance returns created=true first, created=false second with same ID.
	var firstID, secondID uuid.UUID
	for i := 0; i < 2; i++ {
		var created bool
		var ev alerts.AlertEvent
		err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
			var txErr error
			ev, created, txErr = alertsRepo.RecordEventTx(ctx, tx, org.ID, alerts.RecordEventParams{
				Fingerprint: "fp-same",
				DedupKey:    "k-idempotent",
				Status:      "firing",
				Severity:    "medium",
				Title:       "Duplicate delivery",
			})
			return txErr
		})
		if err != nil {
			t.Fatalf("record alert attempt %d: %v", i, err)
		}
		if i == 0 {
			if !created {
				t.Fatal("expected first delivery created=true")
			}
			firstID = ev.ID
		} else {
			if created {
				t.Fatal("expected second delivery created=false")
			}
			secondID = ev.ID
		}
	}
	if firstID != secondID {
		t.Fatalf("idempotent delivery created distinct IDs: %s vs %s", firstID, secondID)
	}
}

func TestJobLeasingConcurrencyRetriesAndDeadLetter(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)

	org, err := orgsRepo.CreateOrganization(ctx, "jobs-org", "Jobs Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}

	const totalJobs = 25
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		for i := 0; i < totalJobs; i++ {
			if _, txErr := jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
				OrganizationID: org.ID,
				JobType:        "process_alert",
				Payload:        map[string]any{"seq": i},
				MaxAttempts:    3,
			}); txErr != nil {
				return txErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("enqueue batch: %v", err)
	}

	// 5 concurrent workers claiming batches simultaneously via FOR UPDATE SKIP LOCKED.
	var mu sync.Mutex
	claimedCounts := make(map[uuid.UUID]int, totalJobs)
	var wg sync.WaitGroup
	for w := 0; w < 5; w++ {
		workerID := fmt.Sprintf("worker-%d", w)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				batch, claimErr := jobsRepo.ClaimBatch(ctx, workerID, 3, 10*time.Second)
				if claimErr != nil {
					t.Errorf("%s ClaimBatch error: %v", workerID, claimErr)
					return
				}
				if len(batch) == 0 {
					return
				}
				for _, job := range batch {
					mu.Lock()
					claimedCounts[job.ID]++
					mu.Unlock()

					if fenceErr := jobsRepo.Complete(ctx, job.ID, "wrong-worker"); !errors.Is(fenceErr, jobs.ErrLeaseLost) {
						t.Errorf("expected ErrLeaseLost for wrong worker, got %v", fenceErr)
					}
					if compErr := jobsRepo.Complete(ctx, job.ID, workerID); compErr != nil {
						t.Errorf("%s Complete(%s) error: %v", workerID, job.ID, compErr)
					}
				}
			}
		}()
	}
	wg.Wait()

	if len(claimedCounts) != totalJobs {
		t.Fatalf("expected %d unique jobs claimed, got %d", totalJobs, len(claimedCounts))
	}
	for id, count := range claimedCounts {
		if count != 1 {
			t.Fatalf("job %s was claimed %d times (expected 1)", id, count)
		}
	}

	// Test retry backoff and dead-letter transition.
	dedupKey := "retry-dedup-1"
	var retryJob jobs.Job
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		var txErr error
		retryJob, txErr = jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: org.ID,
			JobType:        "notify_slack",
			DedupKey:       &dedupKey,
			MaxAttempts:    2,
		})
		return txErr
	})
	if err != nil {
		t.Fatalf("enqueue retry job: %v", err)
	}

	// Active dedup conflict while pending.
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		_, txErr := jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: org.ID,
			JobType:        "notify_slack",
			DedupKey:       &dedupKey,
		})
		return txErr
	})
	if !errors.Is(err, database.ErrConflict) {
		t.Fatalf("expected ErrConflict for active dedup job, got %v", err)
	}

	// Attempt 1 fails -> pending with backoff.
	batch, err := jobsRepo.ClaimBatch(ctx, "worker-retry", 1, 5*time.Second)
	if err != nil || len(batch) != 1 || batch[0].ID != retryJob.ID || batch[0].Attempts != 1 {
		t.Fatalf("unexpected claim 1: batch=%+v err=%v", batch, err)
	}
	if err := jobsRepo.Fail(ctx, retryJob.ID, "worker-retry", "upstream 503", 20*time.Millisecond); err != nil {
		t.Fatalf("fail attempt 1: %v", err)
	}

	time.Sleep(35 * time.Millisecond)

	// Attempt 2 fails -> dead_letter.
	batch, err = jobsRepo.ClaimBatch(ctx, "worker-retry", 1, 5*time.Second)
	if err != nil || len(batch) != 1 || batch[0].Attempts != 2 {
		t.Fatalf("unexpected claim 2: batch=%+v err=%v", batch, err)
	}
	if err := jobsRepo.Fail(ctx, retryJob.ID, "worker-retry", "still 503", 20*time.Millisecond); err != nil {
		t.Fatalf("fail attempt 2: %v", err)
	}

	stored, err := jobsRepo.GetJobByID(ctx, org.ID, retryJob.ID)
	if err != nil {
		t.Fatalf("get dead-letter job: %v", err)
	}
	if stored.Status != jobs.StatusDeadLetter || stored.LastError != "still 503" {
		t.Fatalf("expected dead_letter with last_error='still 503', got %+v", stored)
	}

	// Dead-letter job must not be claimed again.
	if empty, err := jobsRepo.ClaimBatch(ctx, "worker-retry", 5, 5*time.Second); err != nil || len(empty) != 0 {
		t.Fatalf("expected 0 claimable jobs after dead_letter, got len=%d err=%v", len(empty), err)
	}

	// Test expired lease reclamation.
	var leaseJob jobs.Job
	err = database.WithTx(ctx, pool, func(tx pgx.Tx) error {
		var txErr error
		leaseJob, txErr = jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: org.ID,
			JobType:        "reclaim_test",
			MaxAttempts:    2,
		})
		return txErr
	})
	if err != nil {
		t.Fatalf("enqueue leaseJob: %v", err)
	}

	batch, err = jobsRepo.ClaimBatch(ctx, "crashed-worker", 1, 15*time.Millisecond)
	if err != nil || len(batch) != 1 || batch[0].ID != leaseJob.ID {
		t.Fatalf("unexpected initial lease claim: %+v err=%v", batch, err)
	}
	time.Sleep(35 * time.Millisecond)

	reclaimed, err := jobsRepo.ClaimBatch(ctx, "healthy-worker", 1, 5*time.Second)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].ID != leaseJob.ID || reclaimed[0].Attempts != 2 {
		t.Fatalf("expected expired lease reclaim on attempt 2, got %+v err=%v", reclaimed, err)
	}
	if err := jobsRepo.Complete(ctx, leaseJob.ID, "healthy-worker"); err != nil {
		t.Fatalf("complete reclaimed job: %v", err)
	}
}

func TestReadinessProbeWithRealPostgres(t *testing.T) {
	pool := openMigratedTestDB(t)
	logger := logging.New("info", "test", io.Discard)
	reg := health.NewRegistry(logger)
	reg.Register("postgres", database.HealthCheck(pool))

	rec := httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 ready with live postgres pool, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Closing pool simulates Postgres loss: /ready -> 503 while /health -> 200.
	pool.Close()
	rec = httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 not_ready after pool closed, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	reg.LivenessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected liveness 200 even when postgres is down, got %d", rec.Code)
	}
}
