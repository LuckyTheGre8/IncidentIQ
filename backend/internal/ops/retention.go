package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// JobTypeRetentionCleanup identifies background retention & archival worker jobs.
	JobTypeRetentionCleanup = "ops.retention_cleanup"

	defaultOutboxRetentionDays        = 30
	defaultCompletedJobsRetentionDays = 14
	defaultDeliveriesRetentionDays    = 30
	defaultAlertEventsRetentionDays   = 90
	defaultRetentionBatchLimit        = 1000
	hardMaxRetentionBatchLimit        = 5000
)

// ErrInvalidRetentionPolicy indicates unsafe or out-of-range retention TTL settings.
var ErrInvalidRetentionPolicy = errors.New("invalid retention policy")

// RetentionPolicy configures TTL thresholds and per-pass batch size bounds.
// Protected product data (audit_events, incidents, dead_letter/active jobs) is never purged.
type RetentionPolicy struct {
	OutboxRetentionDays        int `json:"outbox_retention_days"`
	CompletedJobsRetentionDays int `json:"completed_jobs_retention_days"`
	DeliveriesRetentionDays    int `json:"deliveries_retention_days"`
	AlertEventsRetentionDays   int `json:"alert_events_retention_days"`
	BatchLimit                 int `json:"batch_limit"`
}

// DefaultRetentionPolicy returns conservative production-safe defaults.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		OutboxRetentionDays:        defaultOutboxRetentionDays,
		CompletedJobsRetentionDays: defaultCompletedJobsRetentionDays,
		DeliveriesRetentionDays:    defaultDeliveriesRetentionDays,
		AlertEventsRetentionDays:   defaultAlertEventsRetentionDays,
		BatchLimit:                 defaultRetentionBatchLimit,
	}
}

// NormalizeRetentionPolicy applies safe defaults and validates non-destructive bounds.
func NormalizeRetentionPolicy(p RetentionPolicy) (RetentionPolicy, error) {
	if p.OutboxRetentionDays == 0 {
		p.OutboxRetentionDays = defaultOutboxRetentionDays
	}
	if p.CompletedJobsRetentionDays == 0 {
		p.CompletedJobsRetentionDays = defaultCompletedJobsRetentionDays
	}
	if p.DeliveriesRetentionDays == 0 {
		p.DeliveriesRetentionDays = defaultDeliveriesRetentionDays
	}
	if p.AlertEventsRetentionDays == 0 {
		p.AlertEventsRetentionDays = defaultAlertEventsRetentionDays
	}
	if p.BatchLimit == 0 {
		p.BatchLimit = defaultRetentionBatchLimit
	}
	if p.OutboxRetentionDays < 1 || p.CompletedJobsRetentionDays < 1 || p.DeliveriesRetentionDays < 1 || p.AlertEventsRetentionDays < 7 {
		return RetentionPolicy{}, fmt.Errorf("%w: retention windows must be >= 1 day (alert_events >= 7 days)", ErrInvalidRetentionPolicy)
	}
	if p.BatchLimit < 1 || p.BatchLimit > hardMaxRetentionBatchLimit {
		return RetentionPolicy{}, fmt.Errorf("%w: batch_limit must be between 1 and %d", ErrInvalidRetentionPolicy, hardMaxRetentionBatchLimit)
	}
	return p, nil
}

// CategoryReport describes retention counts for one table category in a pass.
type CategoryReport struct {
	Category              string    `json:"category"`
	CutoffAt              time.Time `json:"cutoff_at"`
	CandidateCount        int       `json:"candidate_count"`
	DeletedCount          int       `json:"deleted_count"`
	ProtectedSkippedCount int       `json:"protected_skipped_count"`
}

// RetentionReport summarizes a full dry-run or live archival/cleanup pass.
type RetentionReport struct {
	DryRun                bool             `json:"dry_run"`
	ExecutedAt            time.Time        `json:"executed_at"`
	Policy                RetentionPolicy  `json:"policy"`
	Categories            []CategoryReport `json:"categories"`
	TotalDeleted          int              `json:"total_deleted"`
	TotalProtectedSkipped int              `json:"total_protected_skipped"`
}

// ArchiveBatch records provenance for an executed archival/cleanup batch.
type ArchiveBatch struct {
	ID               uuid.UUID      `json:"id"`
	Category         string         `json:"category"`
	DryRun           bool           `json:"dry_run"`
	CutoffAt         time.Time      `json:"cutoff_at"`
	RecordsAffected  int            `json:"records_affected"`
	ProtectedSkipped int            `json:"protected_skipped"`
	Summary          map[string]any `json:"summary"`
	ExecutedAt       time.Time      `json:"executed_at"`
}

// RetentionService archives summary metadata and prunes only expired non-protected records.
type RetentionService struct {
	pool   *pgxpool.Pool
	policy RetentionPolicy
	logger *slog.Logger
}

// NewRetentionService constructs a RetentionService with validated bounds.
func NewRetentionService(pool *pgxpool.Pool, policy RetentionPolicy, logger *slog.Logger) (*RetentionService, error) {
	norm, err := NormalizeRetentionPolicy(policy)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &RetentionService{pool: pool, policy: norm, logger: logger}, nil
}

// RunPass executes one bounded retention & archival cleanup pass at timestamp now.
// Protected entities (audit_events, incidents, pending/leased/dead_letter jobs, and alerts linked to unclosed incidents)
// are never deleted.
func (s *RetentionService) RunPass(ctx context.Context, dryRun bool, now time.Time, overridePolicy *RetentionPolicy) (RetentionReport, error) {
	if s == nil || s.pool == nil {
		return RetentionReport{}, errors.New("retention service unavailable")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()

	policy := s.policy
	if overridePolicy != nil {
		norm, err := NormalizeRetentionPolicy(*overridePolicy)
		if err != nil {
			return RetentionReport{}, err
		}
		policy = norm
	}

	outboxCutoff := now.AddDate(0, 0, -policy.OutboxRetentionDays)
	jobsCutoff := now.AddDate(0, 0, -policy.CompletedJobsRetentionDays)
	delivCutoff := now.AddDate(0, 0, -policy.DeliveriesRetentionDays)
	alertCutoff := now.AddDate(0, 0, -policy.AlertEventsRetentionDays)

	report := RetentionReport{
		DryRun:     dryRun,
		ExecutedAt: now,
		Policy:     policy,
		Categories: make([]CategoryReport, 0, 5),
	}

	err := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		idemCat, err := s.runSimpleCategoryTx(ctx, tx, dryRun, "idempotency_records", now, policy.BatchLimit,
			`SELECT COUNT(*) FROM idempotency_records WHERE expires_at < $1`,
			`WITH doomed AS (SELECT id FROM idempotency_records WHERE expires_at < $1 ORDER BY expires_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED)
			 DELETE FROM idempotency_records t USING doomed d WHERE t.id = d.id`,
		)
		if err != nil {
			return err
		}
		report.Categories = append(report.Categories, idemCat)

		outboxCat, err := s.runSimpleCategoryTx(ctx, tx, dryRun, "outbox_events", outboxCutoff, policy.BatchLimit,
			`SELECT COUNT(*) FROM outbox_events WHERE status = 'published' AND COALESCE(published_at, created_at) < $1`,
			`WITH doomed AS (
				SELECT id FROM outbox_events
				WHERE status = 'published' AND COALESCE(published_at, created_at) < $1
				ORDER BY COALESCE(published_at, created_at) ASC LIMIT $2 FOR UPDATE SKIP LOCKED
			)
			DELETE FROM outbox_events t USING doomed d WHERE t.id = d.id`,
		)
		if err != nil {
			return err
		}
		report.Categories = append(report.Categories, outboxCat)

		jobsCat, err := s.runSimpleCategoryTx(ctx, tx, dryRun, "completed_jobs", jobsCutoff, policy.BatchLimit,
			`SELECT COUNT(*) FROM jobs WHERE status = 'completed' AND COALESCE(completed_at, updated_at) < $1`,
			`WITH doomed AS (
				SELECT id FROM jobs
				WHERE status = 'completed' AND COALESCE(completed_at, updated_at) < $1
				ORDER BY COALESCE(completed_at, updated_at) ASC LIMIT $2 FOR UPDATE SKIP LOCKED
			)
			DELETE FROM jobs t USING doomed d WHERE t.id = d.id`,
		)
		if err != nil {
			return err
		}
		report.Categories = append(report.Categories, jobsCat)

		delivCat, err := s.runSimpleCategoryTx(ctx, tx, dryRun, "notification_deliveries", delivCutoff, policy.BatchLimit,
			`SELECT COUNT(*) FROM notification_deliveries WHERE status = 'sent' AND COALESCE(sent_at, updated_at) < $1`,
			`WITH doomed AS (
				SELECT id FROM notification_deliveries
				WHERE status = 'sent' AND COALESCE(sent_at, updated_at) < $1
				ORDER BY COALESCE(sent_at, updated_at) ASC LIMIT $2 FOR UPDATE SKIP LOCKED
			)
			DELETE FROM notification_deliveries t USING doomed d WHERE t.id = d.id`,
		)
		if err != nil {
			return err
		}
		report.Categories = append(report.Categories, delivCat)

		alertCat, err := s.runAlertArchiveCategoryTx(ctx, tx, dryRun, alertCutoff, policy.BatchLimit)
		if err != nil {
			return err
		}
		report.Categories = append(report.Categories, alertCat)
		return nil
	})
	if err != nil {
		return RetentionReport{}, err
	}

	for _, c := range report.Categories {
		report.TotalDeleted += c.DeletedCount
		report.TotalProtectedSkipped += c.ProtectedSkippedCount
	}

	s.logger.Info("retention cleanup pass finished",
		slog.Bool("dry_run", report.DryRun),
		slog.Int("total_deleted", report.TotalDeleted),
		slog.Int("protected_skipped", report.TotalProtectedSkipped),
	)
	return report, nil
}

func (s *RetentionService) runSimpleCategoryTx(
	ctx context.Context,
	tx pgx.Tx,
	dryRun bool,
	category string,
	cutoff time.Time,
	limit int,
	countSQL, deleteSQL string,
) (CategoryReport, error) {
	rep := CategoryReport{Category: category, CutoffAt: cutoff}
	if err := tx.QueryRow(ctx, countSQL, cutoff).Scan(&rep.CandidateCount); err != nil {
		return CategoryReport{}, fmt.Errorf("count %s candidates: %w", category, err)
	}
	if dryRun || rep.CandidateCount == 0 {
		return rep, nil
	}

	tag, err := tx.Exec(ctx, deleteSQL, cutoff, limit)
	if err != nil {
		return CategoryReport{}, fmt.Errorf("prune %s: %w", category, err)
	}
	rep.DeletedCount = int(tag.RowsAffected())
	if rep.DeletedCount > 0 {
		if err := recordArchiveBatchTx(ctx, tx, category, false, cutoff, rep.DeletedCount, 0, map[string]any{
			"candidate_count": rep.CandidateCount,
		}); err != nil {
			return CategoryReport{}, err
		}
	}
	return rep, nil
}

func (s *RetentionService) runAlertArchiveCategoryTx(
	ctx context.Context,
	tx pgx.Tx,
	dryRun bool,
	cutoff time.Time,
	limit int,
) (CategoryReport, error) {
	rep := CategoryReport{Category: "alert_events", CutoffAt: cutoff}

	// Count alerts older than cutoff still referenced by unclosed incidents (strictly protected).
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM alert_events ae
		WHERE ae.ingested_at < $1
		  AND EXISTS (
			SELECT 1
			FROM incident_alerts ia
			JOIN incidents i ON i.organization_id = ia.organization_id AND i.id = ia.incident_id
			WHERE ia.organization_id = ae.organization_id
			  AND ia.alert_event_id = ae.id
			  AND i.status <> 'closed'
		  )
	`, cutoff).Scan(&rep.ProtectedSkippedCount); err != nil {
		return CategoryReport{}, fmt.Errorf("count protected alert_events: %w", err)
	}

	// Count safely archivable aged alert_events (unlinked or linked only to closed incidents).
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM alert_events ae
		WHERE ae.ingested_at < $1
		  AND NOT EXISTS (
			SELECT 1
			FROM incident_alerts ia
			JOIN incidents i ON i.organization_id = ia.organization_id AND i.id = ia.incident_id
			WHERE ia.organization_id = ae.organization_id
			  AND ia.alert_event_id = ae.id
			  AND i.status <> 'closed'
		  )
	`, cutoff).Scan(&rep.CandidateCount); err != nil {
		return CategoryReport{}, fmt.Errorf("count archivable alert_events: %w", err)
	}

	if dryRun || rep.CandidateCount == 0 {
		return rep, nil
	}

	var deletedCount int
	if err := tx.QueryRow(ctx, `
		WITH archivable AS (
			SELECT ae.id
			FROM alert_events ae
			WHERE ae.ingested_at < $1
			  AND NOT EXISTS (
				SELECT 1
				FROM incident_alerts ia
				JOIN incidents i ON i.organization_id = ia.organization_id AND i.id = ia.incident_id
				WHERE ia.organization_id = ae.organization_id
				  AND ia.alert_event_id = ae.id
				  AND i.status <> 'closed'
			  )
			ORDER BY ae.ingested_at ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		),
		removed AS (
			DELETE FROM alert_events t USING archivable a WHERE t.id = a.id
			RETURNING t.id
		)
		SELECT COUNT(*) FROM removed
	`, cutoff, limit).Scan(&deletedCount); err != nil {
		return CategoryReport{}, fmt.Errorf("archive and prune alert_events: %w", err)
	}
	rep.DeletedCount = deletedCount

	if deletedCount > 0 || rep.ProtectedSkippedCount > 0 {
		if err := recordArchiveBatchTx(ctx, tx, "alert_events", false, cutoff, deletedCount, rep.ProtectedSkippedCount, map[string]any{
			"candidate_count": rep.CandidateCount,
		}); err != nil {
			return CategoryReport{}, err
		}
	}
	return rep, nil
}

func recordArchiveBatchTx(
	ctx context.Context,
	tx pgx.Tx,
	category string,
	dryRun bool,
	cutoff time.Time,
	affected, protectedSkipped int,
	summary map[string]any,
) error {
	if summary == nil {
		summary = map[string]any{}
	}
	raw, _ := json.Marshal(summary)
	_, err := tx.Exec(ctx, `
		INSERT INTO retention_archive_batches (
			category, dry_run, cutoff_at, records_affected, protected_skipped, summary
		)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, category, dryRun, cutoff, affected, protectedSkipped, raw)
	if err != nil {
		return fmt.Errorf("record archive batch for %s: %w", category, err)
	}
	return nil
}

// ListArchiveBatches returns the most recent archival/cleanup batch logs.
func (s *RetentionService) ListArchiveBatches(ctx context.Context, limit int) ([]ArchiveBatch, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, category, dry_run, cutoff_at, records_affected, protected_skipped, summary, executed_at
		FROM retention_archive_batches
		ORDER BY executed_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list archive batches: %w", err)
	}
	defer rows.Close()

	out := make([]ArchiveBatch, 0)
	for rows.Next() {
		var b ArchiveBatch
		var raw []byte
		if err := rows.Scan(
			&b.ID, &b.Category, &b.DryRun, &b.CutoffAt, &b.RecordsAffected,
			&b.ProtectedSkipped, &raw, &b.ExecutedAt,
		); err != nil {
			return nil, err
		}
		b.Summary = map[string]any{}
		_ = json.Unmarshal(raw, &b.Summary)
		out = append(out, b)
	}
	return out, rows.Err()
}

// HandleRetentionJob executes a queued ops.retention_cleanup worker job idempotently.
func (s *RetentionService) HandleRetentionJob(ctx context.Context, job jobs.Job) error {
	if job.JobType != JobTypeRetentionCleanup {
		return nil
	}
	dryRun := false
	if v, ok := job.Payload["dry_run"].(bool); ok {
		dryRun = v
	}
	_, err := s.RunPass(ctx, dryRun, time.Now().UTC(), nil)
	return err
}
