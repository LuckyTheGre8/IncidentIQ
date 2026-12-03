package health

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const defaultCheckTimeout = 2 * time.Second

// CheckFunc verifies a required dependency for readiness.
type CheckFunc func(ctx context.Context) error

type namedCheck struct {
	name    string
	timeout time.Duration
	fn      CheckFunc
}

// Registry manages liveness, readiness checks, and graceful-shutdown drain state.
type Registry struct {
	logger   *slog.Logger
	draining atomic.Bool

	mu     sync.RWMutex
	checks []namedCheck
}

// NewRegistry creates a health/readiness Registry.
func NewRegistry(logger *slog.Logger) *Registry {
	if logger == nil {
		logger = slog.Default()
	}
	return &Registry{logger: logger}
}

// Register adds a named readiness check with the default timeout.
func (r *Registry) Register(name string, fn CheckFunc) {
	r.RegisterWithTimeout(name, defaultCheckTimeout, fn)
}

// RegisterWithTimeout adds a named readiness check with an explicit timeout.
func (r *Registry) RegisterWithTimeout(name string, timeout time.Duration, fn CheckFunc) {
	if name == "" || fn == nil {
		return
	}
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks = append(r.checks, namedCheck{
		name:    name,
		timeout: timeout,
		fn:      fn,
	})
}

// SetDraining toggles the server draining flag, causing readiness probes to fail with 503.
func (r *Registry) SetDraining(draining bool) {
	r.draining.Store(draining)
}

// IsDraining reports whether the server is draining for shutdown.
func (r *Registry) IsDraining() bool {
	return r.draining.Load()
}

// LivenessHandler handles GET /api/v1/health.
// Liveness reports process aliveness and does not fail on external dependency outages or drain state.
func (r *Registry) LivenessHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeProbeJSON(w, http.StatusOK, map[string]any{
			"status":    "alive",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	}
}

// ReadinessHandler handles GET /api/v1/ready.
// Readiness returns 200 only when not draining and all registered dependency checks succeed.
func (r *Registry) ReadinessHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		now := time.Now().UTC().Format(time.RFC3339)
		if r.IsDraining() {
			writeProbeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":    "not_ready",
				"reason":    "shutting_down",
				"timestamp": now,
			})
			return
		}

		checks := r.snapshotChecks()
		results := make(map[string]string, len(checks))
		allOK := true

		for _, chk := range checks {
			ctx, cancel := context.WithTimeout(req.Context(), chk.timeout)
			err := chk.fn(ctx)
			cancel()

			if err != nil {
				allOK = false
				results[chk.name] = "failed"
				r.logger.Warn("readiness check failed",
					slog.String("check", chk.name),
					slog.String("error", err.Error()),
				)
			} else {
				results[chk.name] = "ok"
			}
		}

		if !allOK {
			writeProbeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":    "not_ready",
				"reason":    "dependency_check_failed",
				"checks":    results,
				"timestamp": now,
			})
			return
		}

		writeProbeJSON(w, http.StatusOK, map[string]any{
			"status":    "ready",
			"checks":    results,
			"timestamp": now,
		})
	}
}

func (r *Registry) snapshotChecks() []namedCheck {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]namedCheck, len(r.checks))
	copy(out, r.checks)
	return out
}

func writeProbeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
