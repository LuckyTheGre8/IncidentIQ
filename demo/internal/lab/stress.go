package lab

import (
	"context"
	"time"
)

func runBoundedCPUStress(ctx context.Context, duration time.Duration) {
	if duration > MaxCPUDurationSec*time.Second {
		duration = MaxCPUDurationSec * time.Second
	}
	deadline := time.Now().Add(duration)
	var acc uint64
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		for i := 0; i < 50000; i++ {
			acc += uint64(i * 31)
		}
		// Cooperative yield keeps the host responsive.
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	_ = acc
}
