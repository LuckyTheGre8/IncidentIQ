package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SlackAdapter sends incident notifications to a Slack-compatible incoming webhook URL.
type SlackAdapter struct {
	httpClient *http.Client
}

// NewSlackAdapter constructs a bounded HTTP client adapter for Slack-compatible webhooks.
func NewSlackAdapter(timeout time.Duration) *SlackAdapter {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &SlackAdapter{
		httpClient: &http.Client{Timeout: timeout},
	}
}

// Channel identifies this adapter as the slack_webhook channel.
func (s *SlackAdapter) Channel() string {
	return ChannelSlackWebhook
}

type slackPayload struct {
	Text        string            `json:"text"`
	Channel     string            `json:"channel,omitempty"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackAttachment struct {
	Title string `json:"title"`
	Text  string `json:"text"`
	Color string `json:"color,omitempty"`
}

// Send dispatches a redacted Slack-compatible webhook payload and classifies HTTP/network failures.
func (s *SlackAdapter) Send(ctx context.Context, msg Message, dest ResolvedDestination) error {
	webhookURL := strings.TrimSpace(dest.PlaintextSecret)
	parsed, err := url.Parse(webhookURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return MarkPermanent(fmt.Errorf("invalid slack webhook URL configuration"))
	}

	payload := slackPayload{
		Text:    msg.Subject,
		Channel: dest.Destination.TargetConfig["channel"],
		Attachments: []slackAttachment{
			{
				Title: msg.Subject,
				Text:  msg.Body,
				Color: slackColorForSeverity(msg.Severity),
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return MarkPermanent(fmt.Errorf("marshal slack payload: %w", err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return MarkPermanent(fmt.Errorf("build slack webhook request: %w", err))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		// Never leak full webhook URL in error message.
		return fmt.Errorf("%w: slack webhook request failed for host %s", ErrTransient, parsed.Host)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return fmt.Errorf("%w: slack webhook returned HTTP %d", ErrTransient, resp.StatusCode)
	default:
		return MarkPermanent(fmt.Errorf("slack webhook rejected payload with HTTP %d", resp.StatusCode))
	}
}

func slackColorForSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "#dc2626"
	case "high":
		return "#ea580c"
	case "medium":
		return "#eab308"
	default:
		return "#3b82f6"
	}
}
