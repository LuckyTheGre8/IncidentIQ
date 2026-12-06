package security_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

func TestRedactionMasksSecrets(t *testing.T) {
	input := "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def postgres://admin:dbPass123@db:5432/iq password=my-pass secret_key=my-secret-val bearer=inline-bearer-val sk-1234567890abcdef ghp_abcdef1234567890 AKIAIOSFODNN7EXAMPLE"
	redacted := security.RedactText(input)

	for _, leaked := range []string{"eyJhbGciOiJIUzI1NiJ9.abc.def", "dbPass123", "my-pass", "my-secret-val", "inline-bearer-val", "sk-1234567890abcdef", "ghp_abcdef1234567890", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("secret %q leaked after RedactText: %s", leaked, redacted)
		}
	}

	m := security.RedactMap(map[string]string{
		"service":        "checkout",
		"webhook_secret": "raw-secret-value",
		"note":           "token=secret-inline-token",
	})
	if m["service"] != "checkout" {
		t.Fatalf("unexpected non-secret change: %v", m)
	}
	if m["webhook_secret"] != security.RedactedPlaceholder || strings.Contains(m["note"], "secret-inline-token") {
		t.Fatalf("expected map secret redaction, got: %v", m)
	}
}

func TestWebhookAuthMiddlewareAndReplayProtection(t *testing.T) {
	secret := config.Secret("super-secret-webhook-key-987654")
	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)

	handler := httpserver.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if len(body) == 0 {
				t.Fatal("expected preserved request body for downstream handler")
			}
			w.WriteHeader(http.StatusAccepted)
		}),
		httpserver.RequestID,
		security.WebhookAuthMiddleware(secret, 128, 5*time.Minute, logger),
	)

	payload := []byte(`{"status":"firing","alerts":[{"labels":{"alertname":"HighErrorRate"}}]}`)

	// Valid Bearer token -> 202.
	reqBearer := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(payload))
	reqBearer.Header.Set("Content-Type", "application/json")
	reqBearer.Header.Set("Authorization", "Bearer "+secret.Value())
	recBearer := httptest.NewRecorder()
	handler.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid bearer webhook, got %d", recBearer.Code)
	}

	// Valid HMAC signature + timestamp -> 202.
	now := time.Now().UTC()
	reqSig := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(payload))
	reqSig.Header.Set("Content-Type", "application/json")
	reqSig.Header.Set(security.HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
	reqSig.Header.Set(security.HeaderWebhookSignature, security.SignWebhookPayload(secret.Value(), now, payload))
	recSig := httptest.NewRecorder()
	handler.ServeHTTP(recSig, reqSig)
	if recSig.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid HMAC webhook, got %d", recSig.Code)
	}

	// Replay timestamp (>5m old) -> 401.
	old := now.Add(-10 * time.Minute)
	reqReplay := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(payload))
	reqReplay.Header.Set("Content-Type", "application/json")
	reqReplay.Header.Set(security.HeaderWebhookTimestamp, strconv.FormatInt(old.Unix(), 10))
	reqReplay.Header.Set(security.HeaderWebhookSignature, security.SignWebhookPayload(secret.Value(), old, payload))
	recReplay := httptest.NewRecorder()
	handler.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale replay webhook, got %d", recReplay.Code)
	}

	// Wrong secret -> 401 and secret never logged or returned.
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(payload))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("Authorization", "Bearer wrong-attacker-secret")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong secret, got %d", recBad.Code)
	}
	if strings.Contains(logBuf.String(), secret.Value()) || strings.Contains(logBuf.String(), "wrong-attacker-secret") {
		t.Fatalf("webhook secret leaked in logs: %s", logBuf.String())
	}

	// Wrong Content-Type -> 415.
	reqCT := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(payload))
	reqCT.Header.Set("Content-Type", "text/plain")
	reqCT.Header.Set("Authorization", "Bearer "+secret.Value())
	recCT := httptest.NewRecorder()
	handler.ServeHTTP(recCT, reqCT)
	if recCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", recCT.Code)
	}

	// Oversized payload (>128 bytes) -> 413.
	reqBig := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(bytes.Repeat([]byte("a"), 256)))
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.Header.Set("Authorization", "Bearer "+secret.Value())
	recBig := httptest.NewRecorder()
	handler.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized webhook, got %d", recBig.Code)
	}

	// Secret hash must never equal plaintext.
	if h := security.HashWebhookSecret(secret.Value()); h == secret.Value() || len(h) != 64 {
		t.Fatalf("unexpected webhook secret hash: %q", h)
	}
}

func TestRateLimiterEnforcesBurstAndReturns429(t *testing.T) {
	limiter := security.NewRateLimiter(1, 2)
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/services", nil)
		req.RemoteAddr = "192.0.2.10:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d should succeed, got %d", i+1, rec.Code)
		}
	}

	reqExcess := httptest.NewRequest(http.MethodGet, "/api/v1/services", nil)
	reqExcess.RemoteAddr = "192.0.2.10:12345"
	recExcess := httptest.NewRecorder()
	handler.ServeHTTP(recExcess, reqExcess)
	if recExcess.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on excess request, got %d", recExcess.Code)
	}
	if recExcess.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}

	// Separate client IP has its own bucket.
	reqOther := httptest.NewRequest(http.MethodGet, "/api/v1/services", nil)
	reqOther.RemoteAddr = "192.0.2.99:54321"
	recOther := httptest.NewRecorder()
	handler.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("expected different client IP to succeed, got %d", recOther.Code)
	}
}

func TestWebhookAuthMiddlewareWithSources(t *testing.T) {
	globalSecret := config.Secret("global-shared-secret-value-12345")
	sourceSecret := "source-specific-secret-67890"
	sourceHash := security.HashWebhookSecret(sourceSecret)
	logger := logging.New("info", "test", io.Discard)

	lookup := func(_ context.Context, sourceID string) (string, bool, error) {
		if sourceID == "src-active" {
			return sourceHash, true, nil
		}
		return "", false, nil
	}

	handler := httpserver.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		}),
		security.WebhookAuthMiddlewareWithSources(globalSecret, 4096, 5*time.Minute, logger, lookup),
	)

	body := []byte(`{"status":"firing"}`)

	// Active source with matching Bearer token -> 202.
	reqSrc := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(body))
	reqSrc.Header.Set("Content-Type", "application/json")
	reqSrc.Header.Set(security.HeaderAlertSourceID, "src-active")
	reqSrc.Header.Set("Authorization", "Bearer "+sourceSecret)
	recSrc := httptest.NewRecorder()
	handler.ServeHTTP(recSrc, reqSrc)
	if recSrc.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid per-source secret, got %d", recSrc.Code)
	}

	// Unknown or disabled source with per-source secret -> 401.
	reqDisabled := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(body))
	reqDisabled.Header.Set("Content-Type", "application/json")
	reqDisabled.Header.Set(security.HeaderAlertSourceID, "src-disabled")
	reqDisabled.Header.Set("Authorization", "Bearer "+sourceSecret)
	recDisabled := httptest.NewRecorder()
	handler.ServeHTTP(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for disabled/missing source secret, got %d", recDisabled.Code)
	}
}
