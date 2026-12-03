package httpserver_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func TestRouterErrorEnvelopesAndMiddleware(t *testing.T) {
	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)
	reg := health.NewRegistry(logger)

	router := httpserver.NewRouter(httpserver.RouterOptions{
		HealthHandler: reg.LivenessHandler(),
		ReadyHandler:  reg.ReadinessHandler(),
	})

	handler := httpserver.Chain(
		router,
		httpserver.RequestID,
		httpserver.SecurityHeaders,
		httpserver.Recover(logger),
		httpserver.AccessLog(logger),
		httpserver.MaxBodyBytes(1024),
	)

	t.Run("health endpoint returns request ID and security headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.Header.Set("Authorization", "Bearer super-secret-jwt")
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		reqID := rec.Header().Get(httpserver.HeaderRequestID)
		if reqID == "" {
			t.Fatalf("expected generated X-Request-ID header")
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing nosniff header")
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("missing X-Frame-Options header")
		}
		if strings.Contains(logBuf.String(), "super-secret-jwt") {
			t.Fatalf("Authorization header leaked in access log: %s", logBuf.String())
		}
		if !strings.Contains(logBuf.String(), reqID) {
			t.Fatalf("expected request_id %q in access log: %s", reqID, logBuf.String())
		}
	})

	t.Run("preserves valid X-Request-ID and replaces invalid X-Request-ID", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil)
		req.Header.Set(httpserver.HeaderRequestID, "client-req-42")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if got := rec.Header().Get(httpserver.HeaderRequestID); got != "client-req-42" {
			t.Fatalf("expected preserved request ID, got %q", got)
		}

		badReq := httptest.NewRequest(http.MethodGet, "/api/v1/ready", nil)
		badReq.Header.Set(httpserver.HeaderRequestID, "bad value with spaces")
		badRec := httptest.NewRecorder()
		handler.ServeHTTP(badRec, badReq)
		if got := badRec.Header().Get(httpserver.HeaderRequestID); got == "" || got == "bad value with spaces" {
			t.Fatalf("expected invalid request ID to be replaced, got %q", got)
		}
	})

	t.Run("404 and 405 return consistent JSON error envelope with request_id", func(t *testing.T) {
		req404 := httptest.NewRequest(http.MethodGet, "/api/v1/unknown", nil)
		req404.Header.Set(httpserver.HeaderRequestID, "req-404")
		rec404 := httptest.NewRecorder()
		handler.ServeHTTP(rec404, req404)

		if rec404.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec404.Code)
		}
		var errResp404 httpserver.ErrorResponse
		if err := json.Unmarshal(rec404.Body.Bytes(), &errResp404); err != nil {
			t.Fatalf("expected JSON 404 body: %v", err)
		}
		if errResp404.Error.Code != httpserver.CodeNotFound || errResp404.Error.RequestID != "req-404" {
			t.Fatalf("unexpected 404 envelope: %+v", errResp404)
		}

		req405 := httptest.NewRequest(http.MethodPost, "/api/v1/health", nil)
		req405.Header.Set(httpserver.HeaderRequestID, "req-405")
		rec405 := httptest.NewRecorder()
		handler.ServeHTTP(rec405, req405)

		if rec405.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec405.Code)
		}
		if rec405.Header().Get("Allow") == "" {
			t.Fatalf("expected Allow header on 405")
		}
		var errResp405 httpserver.ErrorResponse
		if err := json.Unmarshal(rec405.Body.Bytes(), &errResp405); err != nil {
			t.Fatalf("expected JSON 405 body: %v", err)
		}
		if errResp405.Error.Code != httpserver.CodeMethodNotAllowed || errResp405.Error.RequestID != "req-405" {
			t.Fatalf("unexpected 405 envelope: %+v", errResp405)
		}
	})
}

func TestRecoverAndMaxBodyBytesMiddleware(t *testing.T) {
	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)

	panicHandler := httpserver.Chain(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("boom internal secret")
		}),
		httpserver.RequestID,
		httpserver.Recover(logger),
	)

	req := httptest.NewRequest(http.MethodGet, "/panic", nil)
	req.Header.Set(httpserver.HeaderRequestID, "req-panic")
	rec := httptest.NewRecorder()
	panicHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "boom internal secret") {
		t.Fatalf("panic detail leaked to HTTP client: %s", rec.Body.String())
	}
	var errResp httpserver.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("expected JSON 500 body: %v", err)
	}
	if errResp.Error.Code != httpserver.CodeInternalError || errResp.Error.RequestID != "req-panic" {
		t.Fatalf("unexpected 500 error response: %+v", errResp)
	}

	bodyHandler := httpserver.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, "payload too large")
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
		httpserver.RequestID,
		httpserver.MaxBodyBytes(16),
	)

	oversizedReq := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("a", 64)))
	oversizedRec := httptest.NewRecorder()
	bodyHandler.ServeHTTP(oversizedRec, oversizedReq)
	if oversizedRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", oversizedRec.Code)
	}
}
