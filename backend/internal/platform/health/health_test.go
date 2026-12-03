package health_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
)

func TestLivenessAndReadinessSemantics(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	reg := health.NewRegistry(logger)

	reg.Register("postgres", func(_ context.Context) error {
		return nil
	})

	// Healthy state: both /health and /ready return 200.
	rec := httptest.NewRecorder()
	reg.LivenessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on liveness, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on readiness, got %d", rec.Code)
	}

	// Failing dependency: readiness returns 503 without leaking error details, liveness remains 200.
	reg.Register("broken_dep", func(_ context.Context) error {
		return errors.New("secret-internal-dsn-failure")
	})

	rec = httptest.NewRecorder()
	reg.LivenessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("liveness must stay 200 when dependency fails, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on failing readiness, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret-internal-dsn-failure") {
		t.Fatalf("readiness response leaked internal error: %s", rec.Body.String())
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if body["status"] != "not_ready" || body["reason"] != "dependency_check_failed" {
		t.Fatalf("unexpected readiness body: %v", body)
	}
}

func TestReadinessDrainingAndTimeouts(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	reg := health.NewRegistry(logger)
	reg.RegisterWithTimeout("slow", 20*time.Millisecond, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})

	rec := httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on check timeout, got %d", rec.Code)
	}

	reg.SetDraining(true)
	rec = httptest.NewRecorder()
	reg.ReadinessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while draining, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"shutting_down"`) {
		t.Fatalf("expected shutting_down reason, got %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	reg.LivenessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("liveness must remain 200 while draining, got %d", rec.Code)
	}
}
