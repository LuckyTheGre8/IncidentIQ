package jobs_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/google/uuid"
)

type memoryJobStore struct {
	mu       sync.Mutex
	jobs     []*jobs.Job
	failErrs []string
	leaseHit bool
}

func (m *memoryJobStore) ClaimBatch(_ context.Context, workerID string, limit int, lease time.Duration) ([]jobs.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	var out []jobs.Job
	for _, j := range m.jobs {
		if len(out) >= limit {
			break
		}
		if j.Status == jobs.StatusPending && !j.RunAfter.After(now) && j.Attempts < j.MaxAttempts {
			j.Status = jobs.StatusLeased
			j.Attempts++
			w := workerID
			until := now.Add(lease)
			j.LeasedBy = &w
			j.LeasedUntil = &until
			out = append(out, *j)
		}
	}
	return out, nil
}

func (m *memoryJobStore) Complete(_ context.Context, jobID uuid.UUID, workerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.leaseHit {
		return jobs.ErrLeaseLost
	}
	for _, j := range m.jobs {
		if j.ID == jobID && j.Status == jobs.StatusLeased && j.LeasedBy != nil && *j.LeasedBy == workerID {
			j.Status = jobs.StatusCompleted
			j.LeasedBy = nil
			j.LeasedUntil = nil
			return nil
		}
	}
	return jobs.ErrLeaseLost
}

func (m *memoryJobStore) Fail(_ context.Context, jobID uuid.UUID, workerID, errMsg string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.ID == jobID && j.Status == jobs.StatusLeased && j.LeasedBy != nil && *j.LeasedBy == workerID {
			j.LastError = errMsg
			m.failErrs = append(m.failErrs, errMsg)
			j.LeasedBy = nil
			j.LeasedUntil = nil
			if j.Attempts >= j.MaxAttempts {
				j.Status = jobs.StatusDeadLetter
			} else {
				j.Status = jobs.StatusPending
				j.RunAfter = time.Now().UTC()
			}
			return nil
		}
	}
	return jobs.ErrLeaseLost
}

func TestWorkerRetryPanicRedactionAndDeadLetter(t *testing.T) {
	orgID := uuid.New()
	j1 := &jobs.Job{
		ID:             uuid.New(),
		OrganizationID: orgID,
		JobType:        "test.job",
		MaxAttempts:    2,
		Status:         jobs.StatusPending,
		RunAfter:       time.Now().UTC().Add(-time.Second),
	}
	store := &memoryJobStore{jobs: []*jobs.Job{j1}}

	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)
	w := jobs.NewWorker(store, jobs.WorkerConfig{
		WorkerID:       "worker-unit-1",
		BatchSize:      5,
		PollInterval:   10 * time.Millisecond,
		LeaseDuration:  time.Second,
		JobTimeout:     time.Second,
		RetryBaseDelay: 5 * time.Millisecond,
		RetryMaxDelay:  20 * time.Millisecond,
		RetryJitter:    0,
	}, logger)

	calls := 0
	w.RegisterHandler("test.job", func(_ context.Context, _ jobs.Job) error {
		calls++
		if calls == 1 {
			return errors.New("upstream error Authorization: Bearer super-secret-worker-leak")
		}
		panic("unexpected nil dereference")
	})

	var deadLetterCalled bool
	w.SetDeadLetterHook(func(_ context.Context, job jobs.Job, reason string) {
		deadLetterCalled = true
		if job.ID != j1.ID || !strings.Contains(reason, "panic") {
			t.Fatalf("unexpected dead letter callback: job=%s reason=%q", job.ID, reason)
		}
	})

	// Attempt 1 fails with redacted error and schedules retry.
	n, err := w.ProcessOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("attempt 1 ProcessOnce: n=%d err=%v", n, err)
	}
	if j1.Status != jobs.StatusPending || j1.Attempts != 1 {
		t.Fatalf("expected pending retry after attempt 1, got status=%s attempts=%d", j1.Status, j1.Attempts)
	}
	if strings.Contains(j1.LastError, "super-secret-worker-leak") || strings.Contains(logBuf.String(), "super-secret-worker-leak") {
		t.Fatalf("raw secret leaked in LastError or logs")
	}

	// Attempt 2 panics -> recovered cleanly and moved to dead_letter with callback.
	n, err = w.ProcessOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("attempt 2 ProcessOnce: n=%d err=%v", n, err)
	}
	if j1.Status != jobs.StatusDeadLetter || j1.Attempts != 2 {
		t.Fatalf("expected dead_letter after attempt 2, got status=%s attempts=%d", j1.Status, j1.Attempts)
	}
	if !deadLetterCalled {
		t.Fatal("expected dead letter hook to run")
	}

	m := w.Metrics()
	if m.Retried != 1 || m.DeadLettered != 1 || m.HandlerPanics != 1 {
		t.Fatalf("unexpected worker metrics: %+v", m)
	}
}

func TestWorkerLeaseLostAndGracefulStop(t *testing.T) {
	j := &jobs.Job{
		ID:             uuid.New(),
		OrganizationID: uuid.New(),
		JobType:        "ok.job",
		MaxAttempts:    3,
		Status:         jobs.StatusPending,
		RunAfter:       time.Now().UTC().Add(-time.Second),
	}
	store := &memoryJobStore{jobs: []*jobs.Job{j}, leaseHit: true}
	w := jobs.NewWorker(store, jobs.WorkerConfig{PollInterval: 5 * time.Millisecond}, logging.New("error", "test", io.Discard))
	w.RegisterHandler("ok.job", func(_ context.Context, _ jobs.Job) error { return nil })

	n, err := w.ProcessOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("ProcessOnce err=%v n=%d", err, n)
	}
	if m := w.Metrics(); m.LeaseLost != 1 || m.Completed != 0 {
		t.Fatalf("expected LeaseLost=1 Completed=0, got %+v", m)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := w.Run(ctx); err != nil {
		t.Fatalf("Worker.Run returned unexpected error: %v", err)
	}
}
