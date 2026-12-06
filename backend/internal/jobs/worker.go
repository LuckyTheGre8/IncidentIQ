package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

// JobStore abstracts durable job claiming and state transitions for the worker loop.
type JobStore interface {
	ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration) ([]Job, error)
	Complete(ctx context.Context, jobID uuid.UUID, workerID string) error
	Fail(ctx context.Context, jobID uuid.UUID, workerID, errMsg string, backoff time.Duration) error
}

// HandlerFunc processes a single claimed job. Returning a non-nil error schedules retry/dead-letter.
type HandlerFunc func(ctx context.Context, job Job) error

// DeadLetterFunc is invoked when a job transitions to dead_letter after exhausting max_attempts.
type DeadLetterFunc func(ctx context.Context, job Job, reason string)

// WorkerConfig controls polling, leasing, and bounded retry backoff.
type WorkerConfig struct {
	WorkerID       string
	BatchSize      int
	PollInterval   time.Duration
	LeaseDuration  time.Duration
	JobTimeout     time.Duration
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	RetryJitter    float64
}

// WorkerMetricsSnapshot provides thread-safe counters for worker observability.
type WorkerMetricsSnapshot struct {
	Claimed       int64
	Completed     int64
	Retried       int64
	DeadLettered  int64
	LeaseLost     int64
	HandlerPanics int64
}

type workerMetrics struct {
	claimed       atomic.Int64
	completed     atomic.Int64
	retried       atomic.Int64
	deadLettered  atomic.Int64
	leaseLost     atomic.Int64
	handlerPanics atomic.Int64
}

func (m *workerMetrics) snapshot() WorkerMetricsSnapshot {
	return WorkerMetricsSnapshot{
		Claimed:       m.claimed.Load(),
		Completed:     m.completed.Load(),
		Retried:       m.retried.Load(),
		DeadLettered:  m.deadLettered.Load(),
		LeaseLost:     m.leaseLost.Load(),
		HandlerPanics: m.handlerPanics.Load(),
	}
}

// Worker claims durable jobs from JobStore, dispatches handlers by job_type,
// retries transient failures with jittered exponential backoff, and dead-letters
// exhausted jobs cleanly.
type Worker struct {
	store        JobStore
	cfg          WorkerConfig
	logger       *slog.Logger
	metrics      workerMetrics
	mu           sync.RWMutex
	handlers     map[string]HandlerFunc
	onDeadLetter DeadLetterFunc
}

// NewWorker constructs a durable job worker with safe default timing bounds.
func NewWorker(store JobStore, cfg WorkerConfig, logger *slog.Logger) *Worker {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.WorkerID == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			host = "worker"
		}
		cfg.WorkerID = fmt.Sprintf("%s-%s", host, uuid.NewString()[:8])
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 10
	}
	if cfg.BatchSize > maxClaimLimit {
		cfg.BatchSize = maxClaimLimit
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 500 * time.Millisecond
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 30 * time.Second
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = 15 * time.Second
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = time.Second
	}
	if cfg.RetryMaxDelay < cfg.RetryBaseDelay {
		cfg.RetryMaxDelay = 60 * time.Second
		if cfg.RetryMaxDelay < cfg.RetryBaseDelay {
			cfg.RetryMaxDelay = cfg.RetryBaseDelay
		}
	}
	if cfg.RetryJitter < 0 || cfg.RetryJitter > 0.5 {
		cfg.RetryJitter = 0.2
	}

	return &Worker{
		store:    store,
		cfg:      cfg,
		logger:   logger,
		handlers: make(map[string]HandlerFunc),
	}
}

// WorkerID returns the stable lease identifier used by this worker instance.
func (w *Worker) WorkerID() string {
	return w.cfg.WorkerID
}

// RegisterHandler binds handler to jobType.
func (w *Worker) RegisterHandler(jobType string, handler HandlerFunc) {
	if jobType == "" || handler == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.handlers[jobType] = handler
}

// SetDeadLetterHook registers a callback triggered when a job reaches dead_letter.
func (w *Worker) SetDeadLetterHook(fn DeadLetterFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onDeadLetter = fn
}

// Metrics returns a point-in-time snapshot of worker counters.
func (w *Worker) Metrics() WorkerMetricsSnapshot {
	return w.metrics.snapshot()
}

// Run polls and processes batches until ctx is cancelled, draining any active batch cleanly.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.store == nil {
		return errors.New("job worker store is nil")
	}

	w.logger.Info("job worker started",
		slog.String("worker_id", w.cfg.WorkerID),
		slog.Duration("poll_interval", w.cfg.PollInterval),
		slog.Duration("lease_duration", w.cfg.LeaseDuration),
	)
	defer w.logger.Info("job worker stopped", slog.String("worker_id", w.cfg.WorkerID))

	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()

	for {
		processed, err := w.ProcessOnce(ctx)
		if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
			w.logger.Error("worker batch claim/process error",
				slog.String("worker_id", w.cfg.WorkerID),
				slog.String("error", security.RedactText(err.Error())),
			)
		}

		if ctx.Err() != nil {
			return nil
		}

		// Drain full batches immediately before sleeping on the poll interval.
		if processed >= w.cfg.BatchSize {
			continue
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// ProcessOnce claims up to BatchSize jobs and runs them synchronously.
func (w *Worker) ProcessOnce(ctx context.Context) (int, error) {
	if w == nil || w.store == nil {
		return 0, errors.New("job worker store is nil")
	}
	batch, err := w.store.ClaimBatch(ctx, w.cfg.WorkerID, w.cfg.BatchSize, w.cfg.LeaseDuration)
	if err != nil {
		return 0, err
	}
	if len(batch) == 0 {
		return 0, nil
	}

	w.metrics.claimed.Add(int64(len(batch)))
	for _, job := range batch {
		w.processJob(ctx, job)
	}
	return len(batch), nil
}

func (w *Worker) processJob(ctx context.Context, job Job) {
	w.mu.RLock()
	handler := w.handlers[job.JobType]
	deadHook := w.onDeadLetter
	w.mu.RUnlock()

	var execErr error
	if handler == nil {
		execErr = fmt.Errorf("no handler registered for job_type %q", job.JobType)
	} else {
		execErr = w.invokeSafely(ctx, handler, job)
	}

	// Use a bounded non-cancelled cleanup context so shutdown mid-batch finishes
	// recording Complete/Fail when possible rather than leaving a dangling lease.
	persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelPersist()

	if execErr == nil {
		if err := w.store.Complete(persistCtx, job.ID, w.cfg.WorkerID); err != nil {
			if errors.Is(err, ErrLeaseLost) {
				w.metrics.leaseLost.Add(1)
				w.logger.Warn("job lease lost before completion",
					slog.String("worker_id", w.cfg.WorkerID),
					slog.String("job_id", job.ID.String()),
				)
				return
			}
			w.logger.Error("failed to mark job completed",
				slog.String("worker_id", w.cfg.WorkerID),
				slog.String("job_id", job.ID.String()),
				slog.String("error", security.RedactText(err.Error())),
			)
			return
		}
		w.metrics.completed.Add(1)
		return
	}

	redactedErr := security.RedactText(execErr.Error())
	backoff := ComputeBackoff(job.Attempts, w.cfg.RetryBaseDelay, w.cfg.RetryMaxDelay, w.cfg.RetryJitter)
	failErr := w.store.Fail(persistCtx, job.ID, w.cfg.WorkerID, redactedErr, backoff)
	if failErr != nil {
		if errors.Is(failErr, ErrLeaseLost) {
			w.metrics.leaseLost.Add(1)
			w.logger.Warn("job lease lost before failure update",
				slog.String("worker_id", w.cfg.WorkerID),
				slog.String("job_id", job.ID.String()),
			)
			return
		}
		w.logger.Error("failed to record job failure",
			slog.String("worker_id", w.cfg.WorkerID),
			slog.String("job_id", job.ID.String()),
			slog.String("error", security.RedactText(failErr.Error())),
		)
		return
	}

	if job.Attempts >= job.MaxAttempts {
		w.metrics.deadLettered.Add(1)
		w.logger.Error("job moved to dead_letter",
			slog.String("worker_id", w.cfg.WorkerID),
			slog.String("job_id", job.ID.String()),
			slog.String("organization_id", job.OrganizationID.String()),
			slog.String("job_type", job.JobType),
			slog.Int("attempts", job.Attempts),
			slog.Int("max_attempts", job.MaxAttempts),
			slog.String("error", redactedErr),
		)
		if deadHook != nil {
			deadHook(persistCtx, job, redactedErr)
		}
		return
	}

	w.metrics.retried.Add(1)
	w.logger.Warn("job failed; scheduled retry",
		slog.String("worker_id", w.cfg.WorkerID),
		slog.String("job_id", job.ID.String()),
		slog.String("organization_id", job.OrganizationID.String()),
		slog.String("job_type", job.JobType),
		slog.Int("attempts", job.Attempts),
		slog.Int("max_attempts", job.MaxAttempts),
		slog.Duration("backoff", backoff),
		slog.String("error", redactedErr),
	)
}

func (w *Worker) invokeSafely(ctx context.Context, handler HandlerFunc, job Job) (err error) {
	jobCtx, cancel := context.WithTimeout(ctx, w.cfg.JobTimeout)
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			w.metrics.handlerPanics.Add(1)
			err = fmt.Errorf("panic in job handler: %v", r)
		}
	}()
	return handler(jobCtx, job)
}
