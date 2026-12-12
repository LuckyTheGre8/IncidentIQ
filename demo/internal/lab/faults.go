package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	MaxFaultTTL       = 60 * time.Second
	DefaultFaultTTL   = 30 * time.Second
	MaxLatencyMs      = 5000
	MaxCPUDurationSec = 10
	MaxMemoryMB       = 64
)

// FaultSpec defines bounded, auto-expiring fault injection settings for the demo environment.
type FaultSpec struct {
	HTTP500Rate    float64   `json:"http_500_rate"`
	SimulatedCrash bool      `json:"simulated_crash"`
	LatencyMs      int       `json:"latency_ms"`
	CPUDurationSec int       `json:"cpu_duration_sec"`
	MemoryMB       int       `json:"memory_mb"`
	DBFailureMode  string    `json:"db_failure_mode,omitempty"`
	TTLSeconds     int       `json:"ttl_seconds,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
}

// FaultController manages safety-gated fault injection and bounded resource stress for a demo service.
type FaultController struct {
	enabled      bool
	mu           sync.RWMutex
	active       FaultSpec
	reqCounter   atomic.Uint64
	stressCancel context.CancelFunc
	heldMemory   [][]byte
}

// NewFaultController creates a FaultController that is strictly disabled outside demo/test environments.
func NewFaultController(enabled bool, env string) *FaultController {
	cleanEnv := strings.ToLower(strings.TrimSpace(env))
	safeEnabled := enabled && (cleanEnv == "demo" || cleanEnv == "test")
	return &FaultController{enabled: safeEnabled}
}

// IsEnabled reports whether fault injection endpoints and hooks are permitted.
func (fc *FaultController) IsEnabled() bool {
	return fc != nil && fc.enabled
}

// Set applies a bounded FaultSpec and returns the normalized state with expiration timestamp.
func (fc *FaultController) Set(spec FaultSpec) (FaultSpec, error) {
	if !fc.IsEnabled() {
		return FaultSpec{}, fmt.Errorf("%w: fault injection is disabled", ErrUnsafeTarget)
	}
	if spec.HTTP500Rate < 0 {
		spec.HTTP500Rate = 0
	} else if spec.HTTP500Rate > 1 {
		spec.HTTP500Rate = 1
	}
	if spec.LatencyMs < 0 {
		spec.LatencyMs = 0
	} else if spec.LatencyMs > MaxLatencyMs {
		spec.LatencyMs = MaxLatencyMs
	}
	if spec.CPUDurationSec < 0 {
		spec.CPUDurationSec = 0
	} else if spec.CPUDurationSec > MaxCPUDurationSec {
		spec.CPUDurationSec = MaxCPUDurationSec
	}
	if spec.MemoryMB < 0 {
		spec.MemoryMB = 0
	} else if spec.MemoryMB > MaxMemoryMB {
		spec.MemoryMB = MaxMemoryMB
	}
	ttl := time.Duration(spec.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = DefaultFaultTTL
	} else if ttl > MaxFaultTTL {
		ttl = MaxFaultTTL
	}
	spec.ExpiresAt = time.Now().UTC().Add(ttl)

	fc.mu.Lock()
	fc.stopStressLocked()
	fc.active = spec
	fc.startStressLocked(spec)
	fc.mu.Unlock()
	return spec, nil
}

// Clear immediately clears all active faults and releases bounded stress allocations.
func (fc *FaultController) Clear() {
	if fc == nil {
		return
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.stopStressLocked()
	fc.active = FaultSpec{}
}

// Snapshot returns the currently active fault state (automatically clearing expired specs).
func (fc *FaultController) Snapshot() FaultSpec {
	if !fc.IsEnabled() {
		return FaultSpec{}
	}
	fc.mu.RLock()
	cur := fc.active
	fc.mu.RUnlock()

	if !cur.ExpiresAt.IsZero() && time.Now().UTC().After(cur.ExpiresAt) {
		fc.Clear()
		return FaultSpec{}
	}
	return cur
}

// DBFailure returns the active database failure mode if set and not expired.
func (fc *FaultController) DBFailure() string {
	return fc.Snapshot().DBFailureMode
}

func (fc *FaultController) stopStressLocked() {
	if fc.stressCancel != nil {
		fc.stressCancel()
		fc.stressCancel = nil
	}
	if len(fc.heldMemory) > 0 {
		fc.heldMemory = nil
		runtime.GC()
	}
}

func (fc *FaultController) startStressLocked(spec FaultSpec) {
	if spec.CPUDurationSec <= 0 && spec.MemoryMB <= 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	fc.stressCancel = cancel

	if spec.MemoryMB > 0 {
		buf := make([]byte, spec.MemoryMB*1024*1024)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		fc.heldMemory = append(fc.heldMemory, buf)
		go func(d time.Duration) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
				fc.mu.Lock()
				fc.heldMemory = nil
				runtime.GC()
				fc.mu.Unlock()
			}
		}(time.Duration(spec.CPUDurationSec+5) * time.Second)
	}

	if spec.CPUDurationSec > 0 {
		go runBoundedCPUStress(ctx, time.Duration(spec.CPUDurationSec)*time.Second)
	}
}

// RegisterRoutes exposes /_lab/faults endpoints for scenario triggers and recovery.
func (fc *FaultController) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /_lab/faults", func(w http.ResponseWriter, _ *http.Request) {
		if !fc.IsEnabled() {
			writeLabJSON(w, http.StatusForbidden, map[string]string{"error": "demo failure lab is disabled"})
			return
		}
		writeLabJSON(w, http.StatusOK, fc.Snapshot())
	})
	mux.HandleFunc("POST /_lab/faults", func(w http.ResponseWriter, r *http.Request) {
		if !fc.IsEnabled() {
			writeLabJSON(w, http.StatusForbidden, map[string]string{"error": "demo failure lab is disabled"})
			return
		}
		var spec FaultSpec
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&spec); err != nil {
			writeLabJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid fault specification"})
			return
		}
		applied, err := fc.Set(spec)
		if err != nil {
			writeLabJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		writeLabJSON(w, http.StatusOK, applied)
	})
	mux.HandleFunc("DELETE /_lab/faults", func(w http.ResponseWriter, _ *http.Request) {
		if !fc.IsEnabled() {
			writeLabJSON(w, http.StatusForbidden, map[string]string{"error": "demo failure lab is disabled"})
			return
		}
		fc.Clear()
		writeLabJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
	})
}

// Middleware enforces deterministic faults on non-lab endpoints when active.
func (fc *FaultController) Middleware(rt *telemetry.Runtime, next http.Handler) http.Handler {
	if !fc.IsEnabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_lab/") {
			next.ServeHTTP(w, r)
			return
		}

		cur := fc.Snapshot()
		if cur.SimulatedCrash {
			span := trace.SpanFromContext(r.Context())
			span.SetStatus(codes.Error, "simulated service crash/unavailable")
			if rt != nil {
				rt.Logger.ErrorContext(r.Context(), "simulated service crash active", "path", r.URL.Path)
			}
			writeLabJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "simulated service crash active",
			})
			return
		}

		if cur.LatencyMs > 0 {
			timer := time.NewTimer(time.Duration(cur.LatencyMs) * time.Millisecond)
			select {
			case <-r.Context().Done():
				timer.Stop()
				writeLabJSON(w, http.StatusRequestTimeout, map[string]string{"error": "request canceled"})
				return
			case <-timer.C:
			}
		}

		if cur.HTTP500Rate > 0 && !strings.HasPrefix(r.URL.Path, "/healthz") && !strings.HasPrefix(r.URL.Path, "/readyz") {
			n := fc.reqCounter.Add(1)
			hit := cur.HTTP500Rate >= 1.0
			if !hit {
				threshold := uint64(cur.HTTP500Rate * 100)
				hit = (n % 100) < threshold
			}
			if hit {
				span := trace.SpanFromContext(r.Context())
				span.SetStatus(codes.Error, "injected HTTP 500 failure")
				if rt != nil {
					rt.Logger.ErrorContext(r.Context(), "injected deterministic HTTP 500 error", "path", r.URL.Path)
				}
				writeLabJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "injected HTTP 500 error (failure simulation lab)",
				})
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func writeLabJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
