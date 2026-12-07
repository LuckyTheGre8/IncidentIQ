package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

const (
	defaultQueryTimeout = 5 * time.Second
	defaultMaxRange     = 6 * time.Hour
	defaultMaxResults   = 50
	hardMaxResults      = 200
	maxResponseBytes    = 2 << 20 // 2 MiB hard cap per telemetry backend HTTP response
)

var (
	serviceSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$`)
	traceIDHexRe  = regexp.MustCompile(`^[a-fA-F0-9]{16,32}$`)

	// ErrInvalidScope indicates an invalid or unauthorized service/environment/trace scope.
	ErrInvalidScope = errors.New("invalid evidence query scope")
	// ErrInvalidWindow indicates an invalid or oversized telemetry query time range.
	ErrInvalidWindow = errors.New("invalid evidence query time window")
	// ErrBackendUnavailable indicates a configured telemetry backend failed, timed out, or returned bad status.
	ErrBackendUnavailable = errors.New("telemetry backend unavailable")
	// ErrUnsupportedTemplate indicates a requested query template is not in the read-only allowlist.
	ErrUnsupportedTemplate = errors.New("unsupported evidence query template")
)

// QueryBounds defines shared execution bounds across Prometheus, Loki, and Tempo adapters.
type QueryBounds struct {
	Timeout    time.Duration
	MaxRange   time.Duration
	MaxResults int
}

// NormalizeBounds returns safe positive bounds within system caps.
func NormalizeBounds(b QueryBounds) QueryBounds {
	if b.Timeout <= 0 {
		b.Timeout = defaultQueryTimeout
	}
	if b.Timeout > 30*time.Second {
		b.Timeout = 30 * time.Second
	}
	if b.MaxRange <= 0 {
		b.MaxRange = defaultMaxRange
	}
	if b.MaxRange > 24*time.Hour {
		b.MaxRange = 24 * time.Hour
	}
	if b.MaxResults <= 0 {
		b.MaxResults = defaultMaxResults
	}
	if b.MaxResults > hardMaxResults {
		b.MaxResults = hardMaxResults
	}
	return b
}

// ValidateServiceScope validates service slug and environment strictly against allowlisted formats.
func ValidateServiceScope(serviceSlug, env string) (string, string, error) {
	normSlug := strings.ToLower(strings.TrimSpace(serviceSlug))
	if !serviceSlugRe.MatchString(normSlug) {
		return "", "", fmt.Errorf("%w: invalid service_name %q", ErrInvalidScope, serviceSlug)
	}
	normEnv := strings.ToLower(strings.TrimSpace(env))
	if !services.IsValidEnvironment(normEnv) {
		return "", "", fmt.Errorf("%w: invalid environment %q", ErrInvalidScope, env)
	}
	return normSlug, normEnv, nil
}

// ValidateTraceID verifies a W3C trace ID is strict 16..32 hex characters (no path traversal).
func ValidateTraceID(traceID string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(traceID))
	if !traceIDHexRe.MatchString(norm) {
		return "", fmt.Errorf("%w: invalid trace_id", ErrInvalidScope)
	}
	return norm, nil
}

// ValidateWindow validates query start and end timestamps against maxRange.
func ValidateWindow(start, end time.Time, maxRange time.Duration) (time.Time, time.Time, error) {
	if start.IsZero() || end.IsZero() {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: start and end timestamps are required", ErrInvalidWindow)
	}
	s := start.UTC()
	e := end.UTC()
	if !e.After(s) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: end must be after start", ErrInvalidWindow)
	}
	if maxRange <= 0 {
		maxRange = defaultMaxRange
	}
	if e.Sub(s) > maxRange {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: window %s exceeds maximum allowed %s", ErrInvalidWindow, e.Sub(s), maxRange)
	}
	return s, e, nil
}

func newBoundedHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchBoundedJSON(ctx context.Context, client *http.Client, req *http.Request, dst any) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return fmt.Errorf("%w: read response: %v", ErrBackendUnavailable, readErr)
	}
	if int64(len(body)) > maxResponseBytes {
		return fmt.Errorf("%w: response exceeded %d byte limit", ErrBackendUnavailable, maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: upstream HTTP %d", ErrBackendUnavailable, resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%w: invalid upstream JSON: %v", ErrBackendUnavailable, err)
	}
	return nil
}

func stableEvidenceID(prefix, key string) string {
	sum := sha256.Sum256([]byte(prefix + "|" + key))
	return prefix + ":" + hex.EncodeToString(sum[:])[:12]
}
