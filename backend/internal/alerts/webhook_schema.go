package alerts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

const (
	maxAlertsPerWebhook = 100
	maxLabelsPerMap     = 64
	maxLabelKeyLen      = 128
	maxLabelValLen      = 1024
	maxAnnotationValLen = 4096
	maxTitleLen         = 240
	maxURLLen           = 1024
	maxGroupKeyLen      = 512
	maxReceiverLen      = 256
	maxFingerprintLen   = 128
)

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

// NormalizedAlert holds validated, bounded, redacted alert fields ready for idempotent persistence.
type NormalizedAlert struct {
	Fingerprint     string
	DedupKey        string
	Status          string
	Severity        string
	Title           string
	ServiceSlug     string
	Environment     string
	Labels          map[string]string
	Annotations     map[string]string
	SourceTimestamp time.Time
}

// ValidateAlertmanagerPayload validates structure, bounds, timestamps, and required fields of an Alertmanager payload.
func ValidateAlertmanagerPayload(p AlertmanagerWebhookPayload) error {
	if strings.TrimSpace(p.Version) != "4" {
		return fmt.Errorf("unsupported Alertmanager payload version %q", p.Version)
	}
	if p.Status != "firing" && p.Status != "resolved" {
		return fmt.Errorf("invalid payload status %q", p.Status)
	}
	if p.TruncatedAlerts < 0 {
		return fmt.Errorf("truncatedAlerts must be non-negative, got %d", p.TruncatedAlerts)
	}
	if len(p.GroupKey) > maxGroupKeyLen {
		return fmt.Errorf("groupKey exceeds limit of %d characters", maxGroupKeyLen)
	}
	if len(p.Receiver) > maxReceiverLen {
		return fmt.Errorf("receiver exceeds limit of %d characters", maxReceiverLen)
	}
	if len(p.ExternalURL) > maxURLLen {
		return fmt.Errorf("externalURL exceeds limit of %d characters", maxURLLen)
	}
	if err := validateStringMap("groupLabels", p.GroupLabels, maxLabelsPerMap, maxLabelValLen); err != nil {
		return err
	}
	if err := validateStringMap("commonLabels", p.CommonLabels, maxLabelsPerMap, maxLabelValLen); err != nil {
		return err
	}
	if err := validateStringMap("commonAnnotations", p.CommonAnnotations, maxLabelsPerMap, maxAnnotationValLen); err != nil {
		return err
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
		if a.Status == "resolved" && !a.EndsAt.IsZero() && a.EndsAt.Before(a.StartsAt) {
			return fmt.Errorf("alert[%d]: endsAt must not precede startsAt", i)
		}
		if len(strings.TrimSpace(a.Fingerprint)) > maxFingerprintLen {
			return fmt.Errorf("alert[%d]: fingerprint exceeds limit of %d characters", i, maxFingerprintLen)
		}
		if len(a.GeneratorURL) > maxURLLen {
			return fmt.Errorf("alert[%d]: generatorURL exceeds limit of %d characters", i, maxURLLen)
		}
		if err := validateStringMap(fmt.Sprintf("alert[%d].labels", i), a.Labels, maxLabelsPerMap, maxLabelValLen); err != nil {
			return err
		}
		if err := validateStringMap(fmt.Sprintf("alert[%d].annotations", i), a.Annotations, maxLabelsPerMap, maxAnnotationValLen); err != nil {
			return err
		}
	}
	return nil
}

func validateStringMap(field string, m map[string]string, maxEntries, maxValLen int) error {
	if len(m) > maxEntries {
		return fmt.Errorf("%s exceeds maximum entry count %d", field, maxEntries)
	}
	for k, v := range m {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("%s contains empty key", field)
		}
		if len(k) > maxLabelKeyLen {
			return fmt.Errorf("%s key exceeds limit of %d characters", field, maxLabelKeyLen)
		}
		if len(v) > maxValLen {
			return fmt.Errorf("%s[%q] exceeds limit of %d characters", field, k, maxValLen)
		}
	}
	return nil
}

// DeriveStableFingerprint returns the upstream Alertmanager fingerprint if present,
// or derives a deterministic SHA-256 hex digest from length-prefixed sorted alert labels.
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
		v := a.Labels[k]
		_, _ = fmt.Fprintf(h, "%d:%s=%d:%s\n", len(k), k, len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ExtractSourceTimestamp determines the authoritative UTC alert transition timestamp.
func ExtractSourceTimestamp(a AlertmanagerAlert) time.Time {
	if a.Status == "resolved" && !a.EndsAt.IsZero() {
		return a.EndsAt.UTC()
	}
	return a.StartsAt.UTC()
}

// DeriveDedupKey returns a deterministic idempotency key for an alert transition.
// Repeated deliveries of the same firing/resolved state produce the exact same key,
// whereas distinct transitions (firing -> resolved, or late/re-fired cycles) produce distinct keys.
func DeriveDedupKey(a AlertmanagerAlert) string {
	fp := DeriveStableFingerprint(a)
	ts := ExtractSourceTimestamp(a).Format(time.RFC3339Nano)
	sum := sha256.Sum256([]byte(fp + "|" + a.Status + "|" + ts))
	return hex.EncodeToString(sum[:])
}

// NormalizeSeverity maps arbitrary alert severity labels onto IncidentIQ's allowed enum.
// Recognized values map to critical, high, medium, low, or informational; unset or
// unrecognized severities default conservatively to medium.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "p1", "page":
		return "critical"
	case "high", "error", "err", "p2", "major":
		return "high"
	case "medium", "warning", "warn", "moderate", "p3":
		return "medium"
	case "low", "minor", "p4":
		return "low"
	case "info", "informational", "notice":
		return "informational"
	default:
		return "medium"
	}
}

// ExtractServiceIdentity extracts normalized service slug and deployment environment from alert labels.
func ExtractServiceIdentity(a AlertmanagerAlert) (slug, env string) {
	for _, k := range []string{"service_name", "service", "app", "job"} {
		if v := strings.ToLower(strings.TrimSpace(a.Labels[k])); v != "" {
			slug = v
			break
		}
	}
	for _, k := range []string{"deployment_environment_name", "deployment_environment", "env", "environment"} {
		if v := strings.ToLower(strings.TrimSpace(a.Labels[k])); v != "" {
			env = v
			break
		}
	}
	return slug, env
}

// NormalizeAlert validates and normalizes an AlertmanagerAlert for durable idempotent persistence,
// deriving deterministic identifiers before redacting potentially sensitive metadata fields.
func NormalizeAlert(a AlertmanagerAlert) NormalizedAlert {
	fp := DeriveStableFingerprint(a)
	dedupKey := DeriveDedupKey(a)
	sourceTS := ExtractSourceTimestamp(a)
	svcSlug, svcEnv := ExtractServiceIdentity(a)
	sev := NormalizeSeverity(a.Labels["severity"])

	title := strings.TrimSpace(a.Annotations["summary"])
	if title == "" {
		alertName := strings.TrimSpace(a.Labels["alertname"])
		if svcSlug != "" {
			title = alertName + " on " + svcSlug
		} else {
			title = alertName
		}
	}
	if len(title) > maxTitleLen {
		title = title[:maxTitleLen]
	}

	labels := security.RedactMap(a.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	annotations := security.RedactMap(a.Annotations)
	if annotations == nil {
		annotations = map[string]string{}
	}

	return NormalizedAlert{
		Fingerprint:     fp,
		DedupKey:        dedupKey,
		Status:          a.Status,
		Severity:        sev,
		Title:           title,
		ServiceSlug:     svcSlug,
		Environment:     svcEnv,
		Labels:          labels,
		Annotations:     annotations,
		SourceTimestamp: sourceTS,
	}
}
