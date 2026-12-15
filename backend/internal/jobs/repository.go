package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	StatusPending    = "pending"
	StatusLeased     = "leased"
	StatusCompleted  = "completed"
	StatusDeadLetter = "dead_letter"

	defaultMaxAttempts = 5
	maxClaimLimit      = 100
	maxErrorLen        = 2000
)

// ErrLeaseLost is returned when completing or failing a job whose lease is no longer held by the worker.
var ErrLeaseLost = errors.New("job lease not held by worker")

// Job represents a durable background task persisted in PostgreSQL.
type Job struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	JobType        string         `json:"job_type"`
	DedupKey       *string        `json:"dedup_key,omitempty"`
	Payload        map[string]any `json:"payload"`
	Status         string         `json:"status"`
	Attempts       int            `json:"attempts"`
	MaxAttempts    int            `json:"max_attempts"`
	RunAfter       time.Time      `json:"run_after"`
	LeasedBy       *string        `json:"leased_by,omitempty"`
	LeasedUntil    *time.Time     `json:"leased_until,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	CompletedAt    *time.Time     `json:"completed_at,omitempty"`
}

// OutboxEvent represents an event recorded atomically alongside domain mutations.
type OutboxEvent struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	AggregateType  string         `json:"aggregate_type"`
	AggregateID    uuid.UUID      `json:"aggregate_id"`
	EventType      string         `json:"event_type"`
	Payload        map[string]any `json:"payload"`
	Status         string         `json:"status"`
	CreatedAt      time.Time      `json:"created_at"`
	PublishedAt    *time.Time     `json:"published_at,omitempty"`
}

// EnqueueParams configures a durable job insertion.
type EnqueueParams struct {
	OrganizationID uuid.UUID
	JobType        string
	DedupKey       *string
	Payload        map[string]any
	MaxAttempts    int
	RunAfter       time.Time
}

// Repository manages transactional outbox events and durable job leasing.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a jobs Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// AppendOutboxTx records an outbox event inside the caller's transaction.
func (r *Repository) AppendOutboxTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, aggregateType string, aggregateID uuid.UUID, eventType string, payload map[string]any) (OutboxEvent, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return OutboxEvent{}, fmt.Errorf("marshal outbox payload: %w", err)
	}

	id := uuid.New()
	var ev OutboxEvent
	var rawPayload []byte
	err = tx.QueryRow(ctx, `
		INSERT INTO outbox_events (id, organization_id, aggregate_type, aggregate_id, event_type, payload)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, organization_id, aggregate_type, aggregate_id, event_type, payload, status, created_at, published_at
	`, id, orgID, aggregateType, aggregateID, eventType, payloadJSON).Scan(
		&ev.ID, &ev.OrganizationID, &ev.AggregateType, &ev.AggregateID, &ev.EventType, &rawPayload, &ev.Status, &ev.CreatedAt, &ev.PublishedAt,
	)
	if err != nil {
		return OutboxEvent{}, database.MapPgError("append outbox event", err)
	}
	if err := json.Unmarshal(rawPayload, &ev.Payload); err != nil {
		return OutboxEvent{}, fmt.Errorf("unmarshal outbox payload: %w", err)
	}
	return ev, nil
}

// EnqueueTx inserts a durable job inside the caller's transaction.
func (r *Repository) EnqueueTx(ctx context.Context, tx pgx.Tx, params EnqueueParams) (Job, error) {
	payloadJSON, maxAttempts, runAfter, err := prepareJobInsert(params)
	if err != nil {
		return Job{}, err
	}

	row := tx.QueryRow(ctx, `
		INSERT INTO jobs (id, organization_id, job_type, dedup_key, payload, max_attempts, run_after)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
		          run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
	`, uuid.New(), params.OrganizationID, params.JobType, params.DedupKey, payloadJSON, maxAttempts, runAfter)
	job, err := scanJobRow(row)
	if err != nil {
		return Job{}, database.MapPgError("enqueue job", err)
	}
	return job, nil
}

// EnqueueIdempotentTx inserts a durable job inside tx, returning the existing active
// job (created=false) when (organization_id, job_type, dedup_key) already has a pending
// or leased job.
func (r *Repository) EnqueueIdempotentTx(ctx context.Context, tx pgx.Tx, params EnqueueParams) (Job, bool, error) {
	if params.DedupKey == nil || *params.DedupKey == "" {
		job, err := r.EnqueueTx(ctx, tx, params)
		if err != nil {
			return Job{}, false, err
		}
		return job, true, nil
	}

	payloadJSON, maxAttempts, runAfter, err := prepareJobInsert(params)
	if err != nil {
		return Job{}, false, err
	}

	row := tx.QueryRow(ctx, `
		INSERT INTO jobs (id, organization_id, job_type, dedup_key, payload, max_attempts, run_after)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (organization_id, job_type, dedup_key)
		WHERE dedup_key IS NOT NULL AND status IN ('pending', 'leased')
		DO NOTHING
		RETURNING id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
		          run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
	`, uuid.New(), params.OrganizationID, params.JobType, params.DedupKey, payloadJSON, maxAttempts, runAfter)
	job, err := scanJobRow(row)
	if err == nil {
		return job, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Job{}, false, database.MapPgError("enqueue idempotent job", err)
	}

	existingRow := tx.QueryRow(ctx, `
		SELECT id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
		       run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
		FROM jobs
		WHERE organization_id = $1 AND job_type = $2 AND dedup_key = $3 AND status IN ('pending', 'leased')
		LIMIT 1
	`, params.OrganizationID, params.JobType, *params.DedupKey)
	existing, err := scanJobRow(existingRow)
	if err != nil {
		return Job{}, false, fmt.Errorf("fetch deduplicated active job: %w", err)
	}
	return existing, false, nil
}

func prepareJobInsert(params EnqueueParams) ([]byte, int, time.Time, error) {
	payload := params.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, time.Time{}, fmt.Errorf("marshal job payload: %w", err)
	}

	maxAttempts := params.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	runAfter := params.RunAfter.UTC()
	if runAfter.IsZero() {
		runAfter = time.Now().UTC()
	}
	return payloadJSON, maxAttempts, runAfter, nil
}

func scanJobRow(row pgx.Row) (Job, error) {
	var job Job
	var rawPayload []byte
	if err := row.Scan(
		&job.ID, &job.OrganizationID, &job.JobType, &job.DedupKey, &rawPayload, &job.Status,
		&job.Attempts, &job.MaxAttempts, &job.RunAfter, &job.LeasedBy, &job.LeasedUntil,
		&job.LastError, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt,
	); err != nil {
		return Job{}, err
	}
	if err := json.Unmarshal(rawPayload, &job.Payload); err != nil {
		return Job{}, fmt.Errorf("unmarshal job payload: %w", err)
	}
	return job, nil
}

// ClaimBatch atomically claims up to limit runnable jobs using FOR UPDATE SKIP LOCKED.
// Expired leases with remaining attempts are reclaimed; expired leases that exhausted
// max_attempts are moved to dead_letter.
func (r *Repository) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration) ([]Job, error) {
	if workerID == "" {
		return nil, errors.New("workerID is required")
	}
	if limit <= 0 {
		limit = 1
	}
	if limit > maxClaimLimit {
		limit = maxClaimLimit
	}
	if leaseDuration <= 0 {
		leaseDuration = 30 * time.Second
	}

	var claimed []Job
	err := database.WithTx(ctx, r.pool, func(tx pgx.Tx) error {
		// Move expired leases that have exhausted attempts into dead_letter before claiming.
		if _, err := tx.Exec(ctx, `
			UPDATE jobs
			SET status = 'dead_letter',
			    leased_by = NULL,
			    leased_until = NULL,
			    last_error = CASE WHEN last_error = '' THEN 'lease expired after max attempts' ELSE last_error END,
			    updated_at = NOW()
			WHERE status = 'leased'
			  AND leased_until <= NOW()
			  AND attempts >= max_attempts
		`); err != nil {
			return fmt.Errorf("dead-letter expired jobs: %w", err)
		}

		leaseMs := leaseDuration.Milliseconds()
		if leaseMs <= 0 {
			leaseMs = 1
		}

		rows, err := tx.Query(ctx, `
			WITH candidate AS (
				SELECT id
				FROM jobs
				WHERE (
					(status = 'pending' AND run_after <= NOW())
					OR (status = 'leased' AND leased_until <= NOW())
				)
				  AND attempts < max_attempts
				ORDER BY run_after ASC, created_at ASC
				LIMIT $3
				FOR UPDATE SKIP LOCKED
			)
			UPDATE jobs j
			SET status = 'leased',
			    attempts = j.attempts + 1,
			    leased_by = $1,
			    leased_until = NOW() + ($2::bigint * INTERVAL '1 millisecond'),
			    updated_at = NOW()
			FROM candidate
			WHERE j.id = candidate.id
			RETURNING j.id, j.organization_id, j.job_type, j.dedup_key, j.payload, j.status,
			          j.attempts, j.max_attempts, j.run_after, j.leased_by, j.leased_until,
			          j.last_error, j.created_at, j.updated_at, j.completed_at
		`, workerID, leaseMs, limit)
		if err != nil {
			return fmt.Errorf("claim job batch: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var job Job
			var rawPayload []byte
			if err := rows.Scan(
				&job.ID, &job.OrganizationID, &job.JobType, &job.DedupKey, &rawPayload, &job.Status,
				&job.Attempts, &job.MaxAttempts, &job.RunAfter, &job.LeasedBy, &job.LeasedUntil,
				&job.LastError, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt,
			); err != nil {
				return fmt.Errorf("scan claimed job: %w", err)
			}
			if err := json.Unmarshal(rawPayload, &job.Payload); err != nil {
				return fmt.Errorf("unmarshal claimed job payload: %w", err)
			}
			claimed = append(claimed, job)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

// Complete marks a leased job completed if and only if workerID still holds the lease.
func (r *Repository) Complete(ctx context.Context, jobID uuid.UUID, workerID string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'completed',
		    leased_by = NULL,
		    leased_until = NULL,
		    completed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1
		  AND status = 'leased'
		  AND leased_by = $2
	`, jobID, workerID)
	if err != nil {
		return fmt.Errorf("complete job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Fail records a job failure while holding the lease, scheduling a retry with backoff
// or moving the job to dead_letter once attempts >= max_attempts.
func (r *Repository) Fail(ctx context.Context, jobID uuid.UUID, workerID, errMsg string, backoff time.Duration) error {
	if len(errMsg) > maxErrorLen {
		errMsg = errMsg[:maxErrorLen]
	}
	if backoff < 0 {
		backoff = 0
	}

	tag, err := r.pool.Exec(ctx, `
		UPDATE jobs
		SET status = CASE WHEN attempts >= max_attempts THEN 'dead_letter' ELSE 'pending' END,
		    run_after = CASE WHEN attempts >= max_attempts THEN run_after ELSE NOW() + ($3::bigint * INTERVAL '1 millisecond') END,
		    leased_by = NULL,
		    leased_until = NULL,
		    last_error = $4,
		    updated_at = NOW()
		WHERE id = $1
		  AND status = 'leased'
		  AND leased_by = $2
	`, jobID, workerID, backoff.Milliseconds(), errMsg)
	if err != nil {
		return fmt.Errorf("fail job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// GetJobByID fetches a job strictly scoped to orgID.
func (r *Repository) GetJobByID(ctx context.Context, orgID, jobID uuid.UUID) (Job, error) {
	var job Job
	var rawPayload []byte
	err := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
		       run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
		FROM jobs
		WHERE organization_id = $1 AND id = $2
	`, orgID, jobID).Scan(
		&job.ID, &job.OrganizationID, &job.JobType, &job.DedupKey, &rawPayload, &job.Status,
		&job.Attempts, &job.MaxAttempts, &job.RunAfter, &job.LeasedBy, &job.LeasedUntil,
		&job.LastError, &job.CreatedAt, &job.UpdatedAt, &job.CompletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Job{}, database.ErrNotFound
		}
		return Job{}, fmt.Errorf("get job: %w", err)
	}
	if err := json.Unmarshal(rawPayload, &job.Payload); err != nil {
		return Job{}, fmt.Errorf("unmarshal job payload: %w", err)
	}
	return job, nil
}

// ListOutboxByOrg lists outbox events strictly scoped to orgID.
func (r *Repository) ListOutboxByOrg(ctx context.Context, orgID uuid.UUID, limit int) ([]OutboxEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, aggregate_type, aggregate_id, event_type, payload, status, created_at, published_at
		FROM outbox_events
		WHERE organization_id = $1
		ORDER BY created_at ASC
		LIMIT $2
	`, orgID, limit)
	if err != nil {
		return nil, fmt.Errorf("list outbox events: %w", err)
	}
	defer rows.Close()

	var out []OutboxEvent
	for rows.Next() {
		var ev OutboxEvent
		var rawPayload []byte
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.AggregateType, &ev.AggregateID, &ev.EventType, &rawPayload, &ev.Status, &ev.CreatedAt, &ev.PublishedAt,
		); err != nil {
			return nil, fmt.Errorf("scan outbox event: %w", err)
		}
		if err := json.Unmarshal(rawPayload, &ev.Payload); err != nil {
			return nil, fmt.Errorf("unmarshal outbox payload: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// MarkOutboxPublished idempotently transitions an outbox event within orgID to published.
func (r *Repository) MarkOutboxPublished(ctx context.Context, orgID, outboxID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE outbox_events
		SET status = 'published',
		    published_at = COALESCE(published_at, NOW())
		WHERE organization_id = $1 AND id = $2 AND status <> 'published'
	`, orgID, outboxID)
	if err != nil {
		return fmt.Errorf("mark outbox published: %w", err)
	}
	return nil
}

// MarkOutboxFailed marks a pending outbox event within orgID as failed after terminal job dead-lettering.
func (r *Repository) MarkOutboxFailed(ctx context.Context, orgID, outboxID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE outbox_events
		SET status = 'failed'
		WHERE organization_id = $1 AND id = $2 AND status = 'pending'
	`, orgID, outboxID)
	if err != nil {
		return fmt.Errorf("mark outbox failed: %w", err)
	}
	return nil
}

// ListJobsByOrg lists jobs strictly scoped to orgID, optionally filtered by status, with bounded pagination.
func (r *Repository) ListJobsByOrg(ctx context.Context, orgID uuid.UUID, status string, limit, offset int) ([]Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	var rows pgx.Rows
	var err error
	if status != "" {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
			       run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
			FROM jobs
			WHERE organization_id = $1 AND status = $2
			ORDER BY created_at DESC
			LIMIT $3 OFFSET $4
		`, orgID, status, limit, offset)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, job_type, dedup_key, payload, status, attempts, max_attempts,
			       run_after, leased_by, leased_until, last_error, created_at, updated_at, completed_at
			FROM jobs
			WHERE organization_id = $1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3
		`, orgID, limit, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	var out []Job
	for rows.Next() {
		job, scanErr := scanJobRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan listed job: %w", scanErr)
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

// RequeueDeadLetterJob moves a dead-letter job back to pending for controlled replay.
func (r *Repository) RequeueDeadLetterJob(ctx context.Context, orgID, jobID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'pending',
		    attempts = 0,
		    run_after = NOW(),
		    leased_by = NULL,
		    leased_until = NULL,
		    updated_at = NOW()
		WHERE organization_id = $1 AND id = $2 AND status = 'dead_letter'
	`, orgID, jobID)
	if err != nil {
		return database.MapPgError("requeue dead-letter job", err)
	}
	if tag.RowsAffected() == 0 {
		return database.ErrNotFound
	}
	return nil
}

// QueueDepthStats summarizes current job queue backlog and oldest pending age for observability.
type QueueDepthStats struct {
	Pending             int64   `json:"pending"`
	Leased              int64   `json:"leased"`
	Completed           int64   `json:"completed"`
	DeadLetter          int64   `json:"dead_letter"`
	OldestPendingAgeSec float64 `json:"oldest_pending_age_seconds"`
}

// CountPendingBacklog returns queued pending jobs bounded by capLimit to protect ingestion latency.
func (r *Repository) CountPendingBacklog(ctx context.Context, capLimit int) (int, error) {
	if capLimit <= 0 {
		capLimit = 5000
	}
	var count int
	err := r.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM (
			SELECT 1
			FROM jobs
			WHERE status = 'pending'
			LIMIT $1
		) sub
	`, capLimit).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count pending job backlog: %w", err)
	}
	return count, nil
}

// QueueDepthStats returns aggregate job counts by status plus oldest pending age.
func (r *Repository) QueueDepthStats(ctx context.Context) (QueueDepthStats, error) {
	var st QueueDepthStats
	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE status = 'pending'),
			COUNT(*) FILTER (WHERE status = 'leased'),
			COUNT(*) FILTER (WHERE status = 'completed'),
			COUNT(*) FILTER (WHERE status = 'dead_letter'),
			COALESCE(EXTRACT(EPOCH FROM (NOW() - MIN(created_at) FILTER (WHERE status = 'pending'))), 0)
		FROM jobs
	`).Scan(&st.Pending, &st.Leased, &st.Completed, &st.DeadLetter, &st.OldestPendingAgeSec)
	if err != nil {
		return QueueDepthStats{}, fmt.Errorf("query job queue depth stats: %w", err)
	}
	return st, nil
}

// ComputeBackoff returns bounded exponential backoff with symmetric jitter for attempt >= 1.
func ComputeBackoff(attempt int, base, maxDelay time.Duration, jitterFraction float64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if base <= 0 {
		base = time.Second
	}
	if maxDelay < base {
		maxDelay = base
	}
	if jitterFraction < 0 {
		jitterFraction = 0
	}
	if jitterFraction > 0.5 {
		jitterFraction = 0.5
	}

	exp := math.Pow(2, float64(attempt-1))
	delay := float64(base) * exp
	if delay > float64(maxDelay) {
		delay = float64(maxDelay)
	}
	if jitterFraction > 0 {
		// Apply +/- jitterFraction around delay using math/rand/v2.
		delta := delay * jitterFraction * (2*rand.Float64() - 1)
		delay += delta
	}
	if delay < 0 {
		return 0
	}
	return time.Duration(delay)
}
