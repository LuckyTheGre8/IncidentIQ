package notifications

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

func TestSignedWebhookAdapterContractAndFailureClassification(t *testing.T) {
	signingSecret := "webhook-signing-secret-123456"
	fixedTime := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)

	var gotSig, gotTs, gotSchema string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Custom-Sig")
		gotTs = r.Header.Get(security.HeaderWebhookTimestamp)
		gotSchema = r.Header.Get("X-IncidentIQ-Schema-Version")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	adapter := NewSignedWebhookAdapter(5 * time.Second)
	adapter.nowFn = func() time.Time { return fixedTime }
	if adapter.Channel() != ChannelWebhook {
		t.Fatalf("expected channel %q, got %q", ChannelWebhook, adapter.Channel())
	}

	msg := Message{
		DeliveryID:     uuid.New(),
		OrganizationID: uuid.New(),
		IncidentID:     uuid.New(),
		EventType:      "incident.opened",
		Severity:       "high",
		ServiceSlug:    "checkout-api",
		Subject:        "Checkout errors",
		Body:           "5xx rate above SLO",
	}
	dest := ResolvedDestination{
		Destination: Destination{
			ID:      uuid.New(),
			Name:    "pager-bridge",
			Channel: ChannelWebhook,
			TargetConfig: map[string]string{
				"url":              srv.URL,
				"signature_header": "X-Custom-Sig",
			},
		},
		PlaintextSecret: signingSecret,
	}

	if err := adapter.Send(context.Background(), msg, dest); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	expectedSig := security.SignWebhookPayload(signingSecret, fixedTime, gotBody)
	if gotSig != expectedSig {
		t.Fatalf("HMAC signature mismatch: got %q want %q", gotSig, expectedSig)
	}
	if gotTs != strconv.FormatInt(fixedTime.Unix(), 10) {
		t.Fatalf("unexpected timestamp header: %q", gotTs)
	}
	if gotSchema != webhookSchemaVersion {
		t.Fatalf("unexpected schema version header: %q", gotSchema)
	}
	var env map[string]any
	if err := json.Unmarshal(gotBody, &env); err != nil || env["event_type"] != "incident.opened" {
		t.Fatalf("unexpected webhook JSON body: %s err=%v", string(gotBody), err)
	}

	// Missing/short secret -> permanent failure
	shortDest := dest
	shortDest.PlaintextSecret = "short"
	if err := adapter.Send(context.Background(), msg, shortDest); !IsPermanent(err) {
		t.Fatalf("expected permanent error for short signing secret, got %v", err)
	}

	// 503 -> transient, 400 -> permanent
	transientSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer transientSrv.Close()
	tDest := dest
	tDest.Destination.TargetConfig = map[string]string{"url": transientSrv.URL}
	if err := adapter.Send(context.Background(), msg, tDest); err == nil || IsPermanent(err) {
		t.Fatalf("expected transient error for HTTP 503, got %v", err)
	}

	permSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer permSrv.Close()
	pDest := dest
	pDest.Destination.TargetConfig = map[string]string{"url": permSrv.URL}
	if err := adapter.Send(context.Background(), msg, pDest); !IsPermanent(err) {
		t.Fatalf("expected permanent error for HTTP 400, got %v", err)
	}
}
