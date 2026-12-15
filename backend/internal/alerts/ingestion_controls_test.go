package alerts

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

type stubResolver struct {
	orgID uuid.UUID
}

func (r stubResolver) ResolveWebhookTarget(_ context.Context, _ *http.Request) (WebhookTarget, error) {
	return WebhookTarget{OrganizationID: r.orgID}, nil
}

type stubIngestor struct {
	err error
}

func (i stubIngestor) IngestAlertmanagerWebhook(_ context.Context, target WebhookTarget, _ AlertmanagerWebhookPayload, _ string) (WebhookIngestResult, error) {
	return WebhookIngestResult{Status: "accepted", OrganizationID: target.OrganizationID}, i.err
}

func sampleValidWebhookBody() []byte {
	return []byte(`{"version":"4","status":"firing","alerts":[{"status":"firing","labels":{"alertname":"DiskFull","service_name":"checkout-api","severity":"high"},"startsAt":"2026-12-15T10:00:00Z"}]}`)
}

func TestWebhookHandlerSurfacesBackpressureAndBatchLimit(t *testing.T) {
	orgID := uuid.New()

	bpHandler := NewWebhookHandler(stubResolver{orgID: orgID}, stubIngestor{
		err: fmt.Errorf("%w: pending=50 max=50", ErrBackpressureActive),
	}, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(sampleValidWebhookBody()))
	rec := httptest.NewRecorder()
	bpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 on backpressure, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected Retry-After: 5 header, got %q", rec.Header().Get("Retry-After"))
	}

	batchHandler := NewWebhookHandler(stubResolver{orgID: orgID}, stubIngestor{
		err: fmt.Errorf("%w: received 25 alerts, max 10", ErrBatchLimitExceeded),
	}, nil)
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(sampleValidWebhookBody()))
	rec2 := httptest.NewRecorder()
	batchHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 on batch limit exceeded, got %d", rec2.Code)
	}
}

func TestIngestionServiceConfigureControlsAndMetricsSnapshot(t *testing.T) {
	svc := NewIngestionService(nil, nil, nil, nil, nil, nil)
	svc.ConfigureControls(250, 25)
	snap := svc.MetricsSnapshot()
	if snap.MaxPendingJobs != 250 || snap.MaxBatchAlerts != 25 {
		t.Fatalf("unexpected ingestion controls snapshot: %+v", snap)
	}
}
