package alerts_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
