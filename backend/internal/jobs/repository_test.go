package jobs_test

import (
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
)

func TestComputeBackoffBounds(t *testing.T) {
	base := 100 * time.Millisecond
	maxDelay := 500 * time.Millisecond

	for attempt := 1; attempt <= 6; attempt++ {
		d := jobs.ComputeBackoff(attempt, base, maxDelay, 0)
		if d < base || d > maxDelay {
			t.Fatalf("attempt %d: backoff %v outside [%v, %v]", attempt, d, base, maxDelay)
		}
	}

	if d := jobs.ComputeBackoff(1, base, maxDelay, 0); d != 100*time.Millisecond {
		t.Fatalf("expected 100ms for attempt 1 without jitter, got %v", d)
	}
	if d := jobs.ComputeBackoff(2, base, maxDelay, 0); d != 200*time.Millisecond {
		t.Fatalf("expected 200ms for attempt 2 without jitter, got %v", d)
	}
	if d := jobs.ComputeBackoff(5, base, maxDelay, 0); d != maxDelay {
		t.Fatalf("expected capped %v for attempt 5 without jitter, got %v", maxDelay, d)
	}

	for i := 0; i < 50; i++ {
		d := jobs.ComputeBackoff(2, base, maxDelay, 0.25)
		if d < 150*time.Millisecond || d > 250*time.Millisecond {
			t.Fatalf("jittered backoff %v outside [150ms, 250ms]", d)
		}
	}
}
