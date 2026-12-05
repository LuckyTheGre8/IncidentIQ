package alerts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const maxAlertsPerWebhook = 100

// AlertmanagerWebhookPayload models Prometheus Alertmanager v4 webhook JSON payloads.
type AlertmanagerWebhookPayload struct {
	Version           string              `json:"version"`
	GroupKey          string              `json:"groupKey"`
	TruncatedAlerts   int                 `json:"truncatedAlerts"`
	Status            string              `json:"status"`
	Receiver          string              `json:"receiver"`
	GroupLabels       map[string]string   `json:"groupLabels"`
	CommonLabels      map[string]string   `json:"commonLabels"`
	CommonAnnotations map[string]string   `json:"commonAnnotations"`
	ExternalURL       string              `json:"externalURL"`
	Alerts            []AlertmanagerAlert `json:"alerts"`
}

// AlertmanagerAlert models an individual alert entry inside an Alertmanager webhook payload.
type AlertmanagerAlert struct {
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt"`
	GeneratorURL string            `json:"generatorURL"`
	Fingerprint  string            `json:"fingerprint"`
}

// ValidateAlertmanagerPayload validates structure, bounds, and required fields of an Alertmanager payload.
func ValidateAlertmanagerPayload(p AlertmanagerWebhookPayload) error {
	if strings.TrimSpace(p.Version) != "4" {
		return fmt.Errorf("unsupported Alertmanager payload version %q", p.Version)
	}
	if p.Status != "firing" && p.Status != "resolved" {
		return fmt.Errorf("invalid payload status %q", p.Status)
	}
	if len(p.Alerts) == 0 {
		return errors.New("alerts list must not be empty")
	}
	if len(p.Alerts) > maxAlertsPerWebhook {
		return fmt.Errorf("alerts count %d exceeds limit %d", len(p.Alerts), maxAlertsPerWebhook)
	}
	for i, a := range p.Alerts {
		if a.Status != "firing" && a.Status != "resolved" {
			return fmt.Errorf("alert[%d]: invalid status %q", i, a.Status)
		}
		if strings.TrimSpace(a.Labels["alertname"]) == "" {
			return fmt.Errorf("alert[%d]: missing labels.alertname", i)
		}
		if a.StartsAt.IsZero() {
			return fmt.Errorf("alert[%d]: startsAt is required", i)
		}
	}
	return nil
}

// DeriveStableFingerprint returns the upstream Alertmanager fingerprint if present,
// or derives a deterministic SHA-256 hex digest from sorted alert labels.
func DeriveStableFingerprint(a AlertmanagerAlert) string {
	if fp := strings.TrimSpace(a.Fingerprint); fp != "" {
		return fp
	}
	keys := make([]string, 0, len(a.Labels))
	for k := range a.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte("="))
		_, _ = h.Write([]byte(a.Labels[k]))
		_, _ = h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// DeriveDedupKey returns a deterministic idempotency key for an alert transition.
// Repeated deliveries of the same firing/resolved state produce the exact same key.
func DeriveDedupKey(a AlertmanagerAlert) string {
	fp := DeriveStableFingerprint(a)
	ts := a.StartsAt.UTC().Format(time.RFC3339Nano)
	if a.Status == "resolved" && !a.EndsAt.IsZero() {
		ts = a.EndsAt.UTC().Format(time.RFC3339Nano)
	}
	sum := sha256.Sum256([]byte(fp + "|" + a.Status + "|" + ts))
	return hex.EncodeToString(sum[:])
}
