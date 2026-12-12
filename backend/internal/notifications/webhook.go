package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

const webhookSchemaVersion = "incidentiq.webhook.v1"

// SignedWebhookAdapter delivers HMAC-SHA256 signed JSON webhook notifications
// to arbitrary customer or partner automation endpoints.
type SignedWebhookAdapter struct {
	httpClient *http.Client
	nowFn      func() time.Time
}

// NewSignedWebhookAdapter constructs a bounded SignedWebhookAdapter.
func NewSignedWebhookAdapter(timeout time.Duration) *SignedWebhookAdapter {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &SignedWebhookAdapter{
		httpClient: &http.Client{Timeout: timeout},
		nowFn:      func() time.Time { return time.Now().UTC() },
	}
}

// Channel identifies this adapter as the generic signed webhook channel.
func (a *SignedWebhookAdapter) Channel() string {
	return ChannelWebhook
}

type webhookEnvelope struct {
	SchemaVersion  string `json:"schema_version"`
	DeliveryID     string `json:"delivery_id"`
	OrganizationID string `json:"organization_id"`
	IncidentID     string `json:"incident_id"`
	EventType      string `json:"event_type"`
	Severity       string `json:"severity"`
	ServiceSlug    string `json:"service_slug,omitempty"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	SentAt         string `json:"sent_at"`
}

// ValidateWebhookTargetURL checks that a generic webhook target URL is safe to invoke.
func ValidateWebhookTargetURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("valid http/https target_config.url is required for webhook")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("target_config.url must not embed credentials")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	switch host {
	case "169.254.169.254", "metadata.google.internal", "100.100.100.200":
		return nil, fmt.Errorf("metadata addresses are forbidden for webhook targets")
	}
	return parsed, nil
}

// Send dispatches a versioned JSON payload signed with HMAC-SHA256 over "<unix>.<body>".
func (a *SignedWebhookAdapter) Send(ctx context.Context, msg Message, dest ResolvedDestination) error {
	targetURL := strings.TrimSpace(dest.Destination.TargetConfig["url"])
	parsed, err := ValidateWebhookTargetURL(targetURL)
	if err != nil {
		return MarkPermanent(err)
	}
	secret := strings.TrimSpace(dest.PlaintextSecret)
	if len(secret) < 16 {
		return MarkPermanent(fmt.Errorf("webhook signing secret is missing or too short"))
	}

	nowFn := a.nowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	envelope := webhookEnvelope{
		SchemaVersion:  webhookSchemaVersion,
		DeliveryID:     msg.DeliveryID.String(),
		OrganizationID: msg.OrganizationID.String(),
		IncidentID:     msg.IncidentID.String(),
		EventType:      msg.EventType,
		Severity:       msg.Severity,
		ServiceSlug:    msg.ServiceSlug,
		Subject:        msg.Subject,
		Body:           msg.Body,
		SentAt:         now.Format(time.RFC3339),
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return MarkPermanent(fmt.Errorf("marshal webhook payload: %w", err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return MarkPermanent(fmt.Errorf("build signed webhook request: %w", err))
	}

	sigHeader := strings.TrimSpace(dest.Destination.TargetConfig["signature_header"])
	if sigHeader == "" || strings.ContainsAny(sigHeader, "\r\n: ") {
		sigHeader = security.HeaderWebhookSignature
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-IncidentIQ-Schema-Version", webhookSchemaVersion)
	req.Header.Set("X-IncidentIQ-Delivery-ID", msg.DeliveryID.String())
	req.Header.Set("X-IncidentIQ-Event", msg.EventType)
	req.Header.Set(security.HeaderWebhookTimestamp, strconv.FormatInt(now.Unix(), 10))
	req.Header.Set(sigHeader, security.SignWebhookPayload(secret, now, body))

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: signed webhook request failed for host %s", ErrTransient, parsed.Host)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return fmt.Errorf("%w: signed webhook returned HTTP %d", ErrTransient, resp.StatusCode)
	default:
		return MarkPermanent(fmt.Errorf("signed webhook rejected payload with HTTP %d", resp.StatusCode))
	}
}
