package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

const (
	maxLogLineChars = 512
)

// LokiQueryOptions configures a bounded, tenant/service-scoped Loki log query.
type LokiQueryOptions struct {
	ServiceSlug string
	Environment string
	TraceID     string
	Severity    string
	Start       time.Time
	End         time.Time
	Limit       int
}

// LogEntry represents a single bounded, secret-redacted log excerpt returned by Loki.
type LogEntry struct {
	EvidenceID string            `json:"evidence_id"`
	Timestamp  time.Time         `json:"timestamp"`
	Line       string            `json:"line"`
	TraceID    string            `json:"trace_id,omitempty"`
	Labels     map[string]string `json:"labels"`
	Truncated  bool              `json:"truncated,omitempty"`
}

// LogEvidence summarizes bounded Loki log excerpts and query provenance.
type LogEvidence struct {
	EvidenceID  string     `json:"evidence_id"`
	LogQL       string     `json:"logql"`
	ServiceSlug string     `json:"service_slug"`
	Environment string     `json:"environment"`
	WindowStart time.Time  `json:"window_start"`
	WindowEnd   time.Time  `json:"window_end"`
	SourceRef   string     `json:"source_ref"`
	Truncated   bool       `json:"truncated"`
	Entries     []LogEntry `json:"entries"`
}

// LokiAdapter queries Grafana Loki with strict cardinality, window, line-size, and redaction guards.
type LokiAdapter struct {
	baseURL string
	bounds  QueryBounds
	client  *http.Client
}

// NewLokiAdapter constructs a bounded Loki log adapter. Empty baseURL returns nil.
func NewLokiAdapter(baseURL string, bounds QueryBounds) *LokiAdapter {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil
	}
	normBounds := NormalizeBounds(bounds)
	return &LokiAdapter{
		baseURL: trimmed,
		bounds:  normBounds,
		client:  newBoundedHTTPClient(normBounds.Timeout),
	}
}

// BuildLogQL constructs a parameterized, low-cardinality LogQL expression from validated inputs.
func BuildLogQL(opts LokiQueryOptions) (string, error) {
	svc, env, err := ValidateServiceScope(opts.ServiceSlug, opts.Environment)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, `{service_name=%q,deployment_environment_name=%q}`, svc, env)

	if strings.TrimSpace(opts.TraceID) != "" {
		tid, tidErr := ValidateTraceID(opts.TraceID)
		if tidErr != nil {
			return "", tidErr
		}
		fmt.Fprintf(&b, ` | trace_id=%q`, tid)
	}

	switch strings.ToLower(strings.TrimSpace(opts.Severity)) {
	case "":
	case "error":
		b.WriteString(` |~ "(?i)(error|fatal|5xx|exception)"`)
	case "warn", "warning":
		b.WriteString(` |~ "(?i)(warn|warning|error|fatal)"`)
	case "info":
		b.WriteString(` |~ "(?i)(info|warn|warning|error|fatal)"`)
	default:
		return "", fmt.Errorf("%w: unsupported log severity filter %q", ErrInvalidScope, opts.Severity)
	}

	return b.String(), nil
}

// QueryLogs executes `/loki/api/v1/query_range` and returns redacted, truncated log excerpts.
func (l *LokiAdapter) QueryLogs(ctx context.Context, opts LokiQueryOptions) (LogEvidence, error) {
	if l == nil {
		return LogEvidence{}, fmt.Errorf("%w: loki not configured", ErrBackendUnavailable)
	}

	s, e, err := ValidateWindow(opts.Start, opts.End, l.bounds.MaxRange)
	if err != nil {
		return LogEvidence{}, err
	}
	logQL, err := BuildLogQL(opts)
	if err != nil {
		return LogEvidence{}, err
	}

	limit := opts.Limit
	if limit <= 0 || limit > l.bounds.MaxResults {
		limit = l.bounds.MaxResults
	}

	qURL, err := url.Parse(l.baseURL + "/loki/api/v1/query_range")
	if err != nil {
		return LogEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	q := qURL.Query()
	q.Set("query", logQL)
	q.Set("start", strconv.FormatInt(s.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(e.UnixNano(), 10))
	// Fetch limit+1 to detect whether upstream held additional matching log lines.
	q.Set("limit", strconv.Itoa(limit+1))
	q.Set("direction", "backward")
	qURL.RawQuery = q.Encode()

	qCtx, cancel := context.WithTimeout(ctx, l.bounds.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, qURL.String(), nil)
	if err != nil {
		return LogEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}

	var apiResp struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Stream map[string]string `json:"stream"`
				Values [][]string        `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := fetchBoundedJSON(qCtx, l.client, req, &apiResp); err != nil {
		return LogEvidence{}, err
	}
	if apiResp.Status != "success" {
		return LogEvidence{}, fmt.Errorf("%w: loki status=%q", ErrBackendUnavailable, apiResp.Status)
	}

	entries := make([]LogEntry, 0, limit)
	for _, stream := range apiResp.Data.Result {
		safeLabels := security.RedactMap(stream.Stream)
		if safeLabels == nil {
			safeLabels = map[string]string{}
		}
		for _, pair := range stream.Values {
			if len(pair) != 2 {
				continue
			}
			tsNs, err := strconv.ParseInt(pair[0], 10, 64)
			if err != nil {
				continue
			}
			ts := time.Unix(0, tsNs).UTC()

			rawLine := pair[1]
			traceID := extractTraceIDFromLog(safeLabels, rawLine)
			redactedLine := security.RedactText(rawLine)
			lineTruncated := false
			if len(redactedLine) > maxLogLineChars {
				redactedLine = redactedLine[:maxLogLineChars] + "... [truncated]"
				lineTruncated = true
			}

			evID := stableEvidenceID("log", pair[0]+"|"+redactedLine)
			entries = append(entries, LogEntry{
				EvidenceID: evID,
				Timestamp:  ts,
				Line:       redactedLine,
				TraceID:    traceID,
				Labels:     safeLabels,
				Truncated:  lineTruncated,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].Timestamp.Equal(entries[j].Timestamp) {
			return entries[i].Timestamp.After(entries[j].Timestamp)
		}
		return entries[i].EvidenceID < entries[j].EvidenceID
	})

	truncated := false
	if len(entries) > limit {
		entries = entries[:limit]
		truncated = true
	}

	svc, env, _ := ValidateServiceScope(opts.ServiceSlug, opts.Environment)
	return LogEvidence{
		EvidenceID:  stableEvidenceID("loki", fmt.Sprintf("%s|%s|%d|%d|%s", svc, env, s.Unix(), e.Unix(), opts.Severity)),
		LogQL:       logQL,
		ServiceSlug: svc,
		Environment: env,
		WindowStart: s,
		WindowEnd:   e,
		SourceRef:   fmt.Sprintf("%s/loki/api/v1/query_range?query=%s&start=%d&end=%d", l.baseURL, url.QueryEscape(logQL), s.UnixNano(), e.UnixNano()),
		Truncated:   truncated,
		Entries:     entries,
	}, nil
}

func extractTraceIDFromLog(labels map[string]string, rawLine string) string {
	for _, k := range []string{"trace_id", "traceId", "traceID"} {
		if tid, err := ValidateTraceID(labels[k]); err == nil {
			return tid
		}
	}
	trimmed := strings.TrimSpace(rawLine)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			for _, k := range []string{"trace_id", "traceId", "traceID"} {
				if v, ok := obj[k].(string); ok {
					if tid, tidErr := ValidateTraceID(v); tidErr == nil {
						return tid
					}
				}
			}
		}
	}
	return ""
}
