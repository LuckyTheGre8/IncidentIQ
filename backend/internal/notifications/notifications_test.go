package notifications

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSecretBoxEncryptDecryptAndMasking(t *testing.T) {
	box, err := NewSecretBox("super-secret-master-key-for-testing")
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	raw := "https://hooks.slack.com/services/T111/B222/topsecret999"
	enc, err := box.Encrypt(raw)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if strings.Contains(enc, "topsecret999") {
		t.Fatalf("ciphertext leaked plaintext secret")
	}
	dec, err := box.Decrypt(enc)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec != raw {
		t.Fatalf("expected %q, got %q", raw, dec)
	}

	wrongBox, _ := NewSecretBox("wrong-key")
	if _, err := wrongBox.Decrypt(enc); err == nil {
		t.Fatalf("expected Decrypt with wrong key to fail")
	}

	masked := MaskSecret(ChannelSlackWebhook, raw)
	if strings.Contains(masked, "topsecret999") || !strings.Contains(masked, "***") {
		t.Fatalf("unexpected masked slack secret: %q", masked)
	}

	dest := Destination{
		ID:               uuid.New(),
		Name:             "ops-slack",
		Channel:          ChannelSlackWebhook,
		SecretCiphertext: enc,
		SecretMasked:     masked,
	}
	jsonBytes, err := json.Marshal(dest)
	if err != nil {
		t.Fatalf("marshal dest: %v", err)
	}
	if strings.Contains(string(jsonBytes), enc) || strings.Contains(string(jsonBytes), "topsecret999") {
		t.Fatalf("Destination JSON exposed encrypted/plaintext secret: %s", string(jsonBytes))
	}
}

func TestRenderNotificationRedactsSecrets(t *testing.T) {
	subj, body := RenderNotification(TemplateData{
		IncidentNumber: 7,
		Title:          "Auth failure Bearer topsecrettoken123",
		Severity:       "critical",
		Status:         "open",
		ServiceSlug:    "checkout-api",
		EventType:      EventIncidentOpened,
		Note:           "api_key=sk_test_secretvalue",
	})
	if strings.Contains(subj, "topsecrettoken123") || strings.Contains(body, "sk_test_secretvalue") {
		t.Fatalf("expected secrets redacted from subject/body: subj=%q body=%q", subj, body)
	}
}

func TestEmailAdapterDisabledAndMockedSend(t *testing.T) {
	disabled := NewEmailAdapter(SMTPConfig{}, nil)
	dest := ResolvedDestination{
		Destination: Destination{
			Channel:      ChannelEmail,
			TargetConfig: map[string]string{"to": "oncall@example.com"},
		},
	}
	msg := Message{Subject: "Alert\r\nBcc: evil@attacker.test", Body: "Line 1\nLine 2"}

	err := disabled.Send(context.Background(), msg, dest)
	if !IsPermanent(err) {
		t.Fatalf("expected permanent error when SMTP_HOST unconfigured, got %v", err)
	}

	var sentAddr string
	var sentRaw string
	adapter := NewEmailAdapter(SMTPConfig{
		Host: "smtp.local",
		Port: 587,
		From: "alerts@example.com",
	}, func(addr string, _ smtp.Auth, _ string, _ []string, raw []byte) error {
		sentAddr = addr
		sentRaw = string(raw)
		return nil
	})
	if err := adapter.Send(context.Background(), msg, dest); err != nil {
		t.Fatalf("mocked email Send failed: %v", err)
	}
	if sentAddr != "smtp.local:587" || strings.Contains(sentRaw, "Subject: Alert\r\nBcc:") {
		t.Fatalf("unexpected email output addr=%q raw=%q", sentAddr, sentRaw)
	}
}

func TestSlackAdapterRetryableVsPermanentAndSecretRedaction(t *testing.T) {
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	defer srv.Close()

	adapter := NewSlackAdapter(2 * time.Second)
	dest := ResolvedDestination{
		Destination:     Destination{Channel: ChannelSlackWebhook, TargetConfig: map[string]string{"channel": "#ops"}},
		PlaintextSecret: srv.URL + "/services/T1/B2/SECRET_PART",
	}
	msg := Message{Subject: "[IncidentIQ][CRITICAL] #42 outage", Body: "Details", Severity: "critical"}

	status = http.StatusOK
	if err := adapter.Send(context.Background(), msg, dest); err != nil {
		t.Fatalf("expected 200 success, got %v", err)
	}

	status = http.StatusTooManyRequests
	err := adapter.Send(context.Background(), msg, dest)
	if err == nil || IsPermanent(err) {
		t.Fatalf("expected transient error for 429, got %v", err)
	}

	status = http.StatusInternalServerError
	err = adapter.Send(context.Background(), msg, dest)
	if err == nil || IsPermanent(err) {
		t.Fatalf("expected transient error for 500, got %v", err)
	}

	status = http.StatusBadRequest
	err = adapter.Send(context.Background(), msg, dest)
	if !IsPermanent(err) {
		t.Fatalf("expected permanent error for 400, got %v", err)
	}

	srv.Close()
	err = adapter.Send(context.Background(), msg, dest)
	if err == nil || strings.Contains(err.Error(), "SECRET_PART") {
		t.Fatalf("expected redacted network error without webhook path secret, got %v", err)
	}
}
