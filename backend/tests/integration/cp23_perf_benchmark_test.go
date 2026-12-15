//go:build integration

package integration_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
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
