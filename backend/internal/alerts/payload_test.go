package alerts_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

func loadSamplePayload(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "observability", "alertmanager", "samples", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read sample %s: %v", path, err)
	}
	return raw
}

func TestAlertmanagerSampleFiringAndResolvedPayloads(t *testing.T) {
	firingRaw := loadSamplePayload(t, "firing-high-error-rate.json")
	resolvedRaw := loadSamplePayload(t, "resolved-high-error-rate.json")

	var firing, resolved alerts.AlertmanagerWebhookPayload
	if err := json.Unmarshal(firingRaw, &firing); err != nil {
		t.Fatalf("unmarshal firing sample: %v", err)
	}
	if err := json.Unmarshal(resolvedRaw, &resolved); err != nil {
		t.Fatalf("unmarshal resolved sample: %v", err)
	}

	if err := alerts.ValidateAlertmanagerPayload(firing); err != nil {
		t.Fatalf("ValidateAlertmanagerPayload(firing): %v", err)
	}
	if err := alerts.ValidateAlertmanagerPayload(resolved); err != nil {
		t.Fatalf("ValidateAlertmanagerPayload(resolved): %v", err)
	}

	// Duplicate delivery yields identical fingerprint and dedup key; firing vs resolved share fingerprint with distinct dedup key.
	fpFire1 := alerts.DeriveStableFingerprint(firing.Alerts[0])
	fpFire2 := alerts.DeriveStableFingerprint(firing.Alerts[0])
	fpRes := alerts.DeriveStableFingerprint(resolved.Alerts[0])
	if fpFire1 != fpFire2 || fpFire1 != fpRes {
		t.Fatalf("fingerprints should match across duplicate/resolved deliveries: %q vs %q vs %q", fpFire1, fpFire2, fpRes)
	}

	dkFire1 := alerts.DeriveDedupKey(firing.Alerts[0])
	dkFire2 := alerts.DeriveDedupKey(firing.Alerts[0])
	dkRes := alerts.DeriveDedupKey(resolved.Alerts[0])
	if dkFire1 != dkFire2 {
		t.Fatalf("duplicate firing delivery produced different dedup keys: %q vs %q", dkFire1, dkFire2)
	}
	if dkFire1 == dkRes {
		t.Fatalf("firing and resolved transitions must produce distinct dedup keys")
	}

	// Fallback fingerprint derivation when Alertmanager omits fingerprint field.
	noFP := firing.Alerts[0]
	noFP.Fingerprint = ""
	if derived := alerts.DeriveStableFingerprint(noFP); derived == "" || derived != alerts.DeriveStableFingerprint(noFP) {
		t.Fatalf("expected deterministic fallback fingerprint, got %q", derived)
	}
}

func TestAuthenticatedWebhookAcceptsSamplePayloadsAndRejectsUnauthorized(t *testing.T) {
	secret := config.Secret("local-dev-webhook-secret-change-me")
	logger := logging.New("info", "test", io.Discard)

	handler := httpserver.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p alerts.AlertmanagerWebhookPayload
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid payload")
				return
			}
			if err := alerts.ValidateAlertmanagerPayload(p); err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				return
			}
			httpserver.WriteJSON(w, http.StatusAccepted, map[string]any{
				"status":      "accepted",
				"alert_count": len(p.Alerts),
			})
		}),
		httpserver.RequestID,
		security.WebhookAuthMiddleware(secret, 512<<10, 5*time.Minute, logger),
	)

	for _, sample := range []string{"firing-high-error-rate.json", "resolved-high-error-rate.json"} {
		body := loadSamplePayload(t, sample)

		// Unauthenticated request -> 401.
		unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(body))
		unauthReq.Header.Set("Content-Type", "application/json")
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without secret expected 401, got %d", sample, unauthRec.Code)
		}

		// Authenticated Alertmanager Bearer secret -> 202.
		authReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/alertmanager", bytes.NewReader(body))
		authReq.Header.Set("Content-Type", "application/json")
		authReq.Header.Set("Authorization", "Bearer "+secret.Value())
		authRec := httptest.NewRecorder()
		handler.ServeHTTP(authRec, authReq)
		if authRec.Code != http.StatusAccepted {
			t.Fatalf("%s with valid secret expected 202, got %d (%s)", sample, authRec.Code, authRec.Body.String())
		}
	}
}

func TestValidateAlertmanagerPayloadRejectsBoundsAndBadTimestamps(t *testing.T) {
	baseAlert := func() alerts.AlertmanagerAlert {
		return alerts.AlertmanagerAlert{
			Status:   "firing",
			Labels:   map[string]string{"alertname": "DemoHighHTTPErrorRate", "severity": "critical"},
			StartsAt: time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC),
		}
	}

	// Empty alerts rejected.
	if err := alerts.ValidateAlertmanagerPayload(alerts.AlertmanagerWebhookPayload{
		Version: "4",
		Status:  "firing",
	}); err == nil {
		t.Fatal("expected error for empty alerts list")
	}

	// Resolved alert where endsAt precedes startsAt rejected.
	badResolved := baseAlert()
	badResolved.Status = "resolved"
	badResolved.EndsAt = badResolved.StartsAt.Add(-time.Minute)
	if err := alerts.ValidateAlertmanagerPayload(alerts.AlertmanagerWebhookPayload{
		Version: "4",
		Status:  "resolved",
		Alerts:  []alerts.AlertmanagerAlert{badResolved},
	}); err == nil || !strings.Contains(err.Error(), "endsAt") {
		t.Fatalf("expected endsAt validation error, got %v", err)
	}

	// Over 100 alerts rejected.
	tooMany := make([]alerts.AlertmanagerAlert, 101)
	for i := range tooMany {
		tooMany[i] = baseAlert()
	}
	if err := alerts.ValidateAlertmanagerPayload(alerts.AlertmanagerWebhookPayload{
		Version: "4",
		Status:  "firing",
		Alerts:  tooMany,
	}); err == nil {
		t.Fatal("expected error when alerts exceed 100")
	}

	// Too many labels rejected.
	manyLabels := baseAlert()
	for i := 0; i < 65; i++ {
		manyLabels.Labels[strings.Repeat("k", 3)+string(rune('a'+i%26))+string(rune('0'+i/26))] = "v"
	}
	if err := alerts.ValidateAlertmanagerPayload(alerts.AlertmanagerWebhookPayload{
		Version: "4",
		Status:  "firing",
		Alerts:  []alerts.AlertmanagerAlert{manyLabels},
	}); err == nil {
		t.Fatal("expected error when alert labels exceed limit")
	}
}

func TestFingerprintCollisionResistanceSeverityAndNormalization(t *testing.T) {
	ts := time.Date(2026, 12, 5, 17, 5, 0, 0, time.UTC)

	// Length-prefixed canonical encoding avoids newline separator collisions.
	a1 := alerts.AlertmanagerAlert{
		Status:   "firing",
		Labels:   map[string]string{"alertname": "A", "k": "v\nx=y"},
		StartsAt: ts,
	}
	a2 := alerts.AlertmanagerAlert{
		Status:   "firing",
		Labels:   map[string]string{"alertname": "A", "k": "v", "x": "y"},
		StartsAt: ts,
	}
	if alerts.DeriveStableFingerprint(a1) == alerts.DeriveStableFingerprint(a2) {
		t.Fatal("expected distinct fingerprints for distinct label structures")
	}

	// Secret values in labels/annotations are redacted during normalization.
	norm := alerts.NormalizeAlert(alerts.AlertmanagerAlert{
		Status: "firing",
		Labels: map[string]string{
			"alertname":                   "DemoHighLatency",
			"service_name":                "Checkout-API",
			"deployment_environment_name": "DEMO",
			"severity":                    "WARN",
			"api_token":                   "secret-leak-token-value",
		},
		Annotations: map[string]string{
			"summary":     "Latency spike",
			"description": "Authorization: Bearer super-secret-jwt-value",
		},
		StartsAt: ts,
	})
	if norm.Severity != "medium" {
		t.Fatalf("expected severity warning->medium, got %q", norm.Severity)
	}
	if norm.ServiceSlug != "checkout-api" || norm.Environment != "demo" {
		t.Fatalf("unexpected service identity: slug=%q env=%q", norm.ServiceSlug, norm.Environment)
	}
	if strings.Contains(norm.Labels["api_token"], "secret-leak-token-value") {
		t.Fatalf("sensitive label value not redacted: %q", norm.Labels["api_token"])
	}
	if strings.Contains(norm.Annotations["description"], "super-secret-jwt-value") {
		t.Fatalf("sensitive annotation value not redacted: %q", norm.Annotations["description"])
	}
}
