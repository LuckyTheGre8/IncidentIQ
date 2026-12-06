package alerts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

type stubResolver struct {
	target alerts.WebhookTarget
	err    error
}

func (s stubResolver) ResolveWebhookTarget(_ context.Context, _ *http.Request) (alerts.WebhookTarget, error) {
	return s.target, s.err
}

type stubIngestor struct {
	result alerts.WebhookIngestResult
	err    error
	calls  int
}

func (s *stubIngestor) IngestAlertmanagerWebhook(_ context.Context, target alerts.WebhookTarget, payload alerts.AlertmanagerWebhookPayload, _ string) (alerts.WebhookIngestResult, error) {
	s.calls++
	if s.err != nil {
		return alerts.WebhookIngestResult{}, s.err
	}
	res := s.result
	res.OrganizationID = target.OrganizationID
	if res.Status == "" {
		res.Status = "accepted"
	}
	if res.Accepted == 0 {
		res.Accepted = len(payload.Alerts)
	}
	return res, nil
}

func TestWebhookHandlerValidationScopeAndPersistenceGate(t *testing.T) {
	secret := config.Secret("test-webhook-endpoint-secret-123456")
	logger := logging.New("info", "test", io.Discard)
	orgID := uuid.New()
	validPayload := loadSamplePayload(t, "firing-high-error-rate.json")

	ingestor := &stubIngestor{}
	handler := httpserver.Chain(
		alerts.NewWebhookHandler(stubResolver{target: alerts.WebhookTarget{OrganizationID: orgID}}, ingestor, logger),
		httpserver.RequestID,
		security.WebhookAuthMiddleware(secret, 512<<10, 5*time.Minute, logger),
	)

	// 1. Valid request succeeds with 202 and invokes ingestor once.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(validPayload))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Authorization", "Bearer "+secret.Value())
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on valid webhook, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	if ingestor.calls != 1 {
		t.Fatalf("expected 1 ingestor call, got %d", ingestor.calls)
	}
	var out alerts.WebhookIngestResult
	if err := json.Unmarshal(recOK.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response JSON: %v", err)
	}
	if out.OrganizationID != orgID || out.Accepted != 1 {
		t.Fatalf("unexpected response payload: %+v", out)
	}

	// 2. Trailing JSON garbage is rejected with 400 before ingestor runs.
	trailingBody := append(append([]byte{}, validPayload...), []byte(`{"extra":true}`)...)
	reqTrail := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(trailingBody))
	reqTrail.Header.Set("Content-Type", "application/json")
	reqTrail.Header.Set("Authorization", "Bearer "+secret.Value())
	recTrail := httptest.NewRecorder()
	handler.ServeHTTP(recTrail, reqTrail)
	if recTrail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON object, got %d", recTrail.Code)
	}
	if ingestor.calls != 1 {
		t.Fatalf("ingestor must not run on invalid payload; calls=%d", ingestor.calls)
	}

	// 3. Ambiguous organization scope fails with 400 before ingestor runs.
	ambigHandler := httpserver.Chain(
		alerts.NewWebhookHandler(stubResolver{err: alerts.ErrWebhookTenantRequired}, ingestor, logger),
		httpserver.RequestID,
		security.WebhookAuthMiddleware(secret, 512<<10, 5*time.Minute, logger),
	)
	reqAmbig := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(validPayload))
	reqAmbig.Header.Set("Content-Type", "application/json")
	reqAmbig.Header.Set("Authorization", "Bearer "+secret.Value())
	recAmbig := httptest.NewRecorder()
	ambigHandler.ServeHTTP(recAmbig, reqAmbig)
	if recAmbig.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ambiguous organization scope, got %d", recAmbig.Code)
	}

	// 4. Storage failure never returns 202 (returns 500 JSON error envelope).
	failIngestor := &stubIngestor{err: errors.New("db write failed")}
	failHandler := httpserver.Chain(
		alerts.NewWebhookHandler(stubResolver{target: alerts.WebhookTarget{OrganizationID: orgID}}, failIngestor, logger),
		httpserver.RequestID,
		security.WebhookAuthMiddleware(secret, 512<<10, 5*time.Minute, logger),
	)
	reqFail := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(validPayload))
	reqFail.Header.Set("Content-Type", "application/json")
	reqFail.Header.Set("Authorization", "Bearer "+secret.Value())
	recFail := httptest.NewRecorder()
	failHandler.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on ingest failure, got %d", recFail.Code)
	}
	if !strings.Contains(recFail.Body.String(), `"internal_error"`) {
		t.Fatalf("expected structured error JSON, got %s", recFail.Body.String())
	}
}
