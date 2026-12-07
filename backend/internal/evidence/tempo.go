package evidence

import (
	"context"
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
	maxTraceSearchResults = 20
	maxSpansPerTrace      = 50
)

// TraceSearchQuery configures a bounded Tempo trace search by service, environment, and time range.
type TraceSearchQuery struct {
	ServiceSlug string
	Environment string
	Start       time.Time
	End         time.Time
	Limit       int
}

// TraceSearchMatch summarizes a candidate trace returned by Tempo `/api/search`.
type TraceSearchMatch struct {
	EvidenceID    string    `json:"evidence_id"`
	TraceID       string    `json:"trace_id"`
	RootService   string    `json:"root_service"`
	RootOperation string    `json:"root_operation"`
	StartTime     time.Time `json:"start_time"`
	DurationMs    int64     `json:"duration_ms"`
	DeepLink      string    `json:"deep_link"`
}

// TraceSpanSummary represents a bounded, redacted span inside an inspected trace.
type TraceSpanSummary struct {
	SpanID      string            `json:"span_id"`
	ServiceName string            `json:"service_name"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind,omitempty"`
	StatusCode  string            `json:"status_code,omitempty"`
	StatusMsg   string            `json:"status_message,omitempty"`
	DurationMs  float64           `json:"duration_ms"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

// TraceDetailEvidence summarizes a specific Tempo trace lookup with spans and deep link.
type TraceDetailEvidence struct {
	EvidenceID     string             `json:"evidence_id"`
	TraceID        string             `json:"trace_id"`
	RootService    string             `json:"root_service,omitempty"`
	RootOperation  string             `json:"root_operation,omitempty"`
	SpanCount      int                `json:"span_count"`
	ErrorSpanCount int                `json:"error_span_count"`
	Services       []string           `json:"services"`
	DeepLink       string             `json:"deep_link"`
	SourceRef      string             `json:"source_ref"`
	Truncated      bool               `json:"truncated"`
	Spans          []TraceSpanSummary `json:"spans"`
}

// TraceSearchEvidence wraps bounded Tempo search results and query provenance.
type TraceSearchEvidence struct {
	EvidenceID  string             `json:"evidence_id"`
	ServiceSlug string             `json:"service_slug"`
	Environment string             `json:"environment"`
	Query       string             `json:"query"`
	WindowStart time.Time          `json:"window_start"`
	WindowEnd   time.Time          `json:"window_end"`
	SourceRef   string             `json:"source_ref"`
	Truncated   bool               `json:"truncated"`
	Matches     []TraceSearchMatch `json:"matches"`
}

// TempoAdapter performs bounded read-only trace searches and trace ID lookups against Grafana Tempo.
type TempoAdapter struct {
	baseURL    string
	grafanaURL string
	bounds     QueryBounds
	client     *http.Client
}

// NewTempoAdapter creates a Tempo adapter. Empty baseURL returns nil.
func NewTempoAdapter(baseURL, grafanaURL string, bounds QueryBounds) *TempoAdapter {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil
	}
	normBounds := NormalizeBounds(bounds)
	return &TempoAdapter{
		baseURL:    trimmed,
		grafanaURL: strings.TrimRight(strings.TrimSpace(grafanaURL), "/"),
		bounds:     normBounds,
		client:     newBoundedHTTPClient(normBounds.Timeout),
	}
}

// BuildTraceDeepLink constructs an operator deep link to Grafana Explore (when configured)
// or directly to the Tempo trace endpoint.
func (t *TempoAdapter) BuildTraceDeepLink(traceID string) string {
	norm, err := ValidateTraceID(traceID)
	if err != nil {
		return ""
	}
	if t.grafanaURL != "" {
		return fmt.Sprintf("%s/explore?left=%s", t.grafanaURL, url.QueryEscape(fmt.Sprintf(`["now-1h","now","Tempo",{"query":%q,"queryType":"traceql"}]`, norm)))
	}
	return fmt.Sprintf("%s/api/traces/%s", t.baseURL, norm)
}

// SearchTraces queries Tempo `/api/search` strictly scoped to serviceSlug and env within [Start, End].
func (t *TempoAdapter) SearchTraces(ctx context.Context, opts TraceSearchQuery) (TraceSearchEvidence, error) {
	if t == nil {
		return TraceSearchEvidence{}, fmt.Errorf("%w: tempo not configured", ErrBackendUnavailable)
	}
	s, e, err := ValidateWindow(opts.Start, opts.End, t.bounds.MaxRange)
	if err != nil {
		return TraceSearchEvidence{}, err
	}
	svc, env, err := ValidateServiceScope(opts.ServiceSlug, opts.Environment)
	if err != nil {
		return TraceSearchEvidence{}, err
	}

	limit := opts.Limit
	if limit <= 0 || limit > t.bounds.MaxResults {
		limit = t.bounds.MaxResults
	}
	if limit > maxTraceSearchResults {
		limit = maxTraceSearchResults
	}

	tagsQuery := fmt.Sprintf("service.name=%s deployment.environment.name=%s", svc, env)
	qURL, err := url.Parse(t.baseURL + "/api/search")
	if err != nil {
		return TraceSearchEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	q := qURL.Query()
	q.Set("tags", tagsQuery)
	q.Set("start", strconv.FormatInt(s.Unix(), 10))
	q.Set("end", strconv.FormatInt(e.Unix(), 10))
	q.Set("limit", strconv.Itoa(limit+1))
	qURL.RawQuery = q.Encode()

	qCtx, cancel := context.WithTimeout(ctx, t.bounds.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, qURL.String(), nil)
	if err != nil {
		return TraceSearchEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}

	var apiResp struct {
		Traces []struct {
			TraceID           string `json:"traceID"`
			RootServiceName   string `json:"rootServiceName"`
			RootTraceName     string `json:"rootTraceName"`
			StartTimeUnixNano string `json:"startTimeUnixNano"`
			DurationMs        int64  `json:"durationMs"`
		} `json:"traces"`
	}
	if err := fetchBoundedJSON(qCtx, t.client, req, &apiResp); err != nil {
		return TraceSearchEvidence{}, err
	}

	truncated := false
	rawTraces := apiResp.Traces
	if len(rawTraces) > limit {
		rawTraces = rawTraces[:limit]
		truncated = true
	}

	matches := make([]TraceSearchMatch, 0, len(rawTraces))
	for _, rt := range rawTraces {
		tid, tidErr := ValidateTraceID(rt.TraceID)
		if tidErr != nil {
			continue
		}
		var startTS time.Time
		if ns, parseErr := strconv.ParseInt(rt.StartTimeUnixNano, 10, 64); parseErr == nil {
			startTS = time.Unix(0, ns).UTC()
		}
		matches = append(matches, TraceSearchMatch{
			EvidenceID:    stableEvidenceID("trace", tid),
			TraceID:       tid,
			RootService:   strings.TrimSpace(rt.RootServiceName),
			RootOperation: security.RedactText(strings.TrimSpace(rt.RootTraceName)),
			StartTime:     startTS,
			DurationMs:    rt.DurationMs,
			DeepLink:      t.BuildTraceDeepLink(tid),
		})
	}

	return TraceSearchEvidence{
		EvidenceID:  stableEvidenceID("tempo-search", fmt.Sprintf("%s|%s|%d|%d", svc, env, s.Unix(), e.Unix())),
		ServiceSlug: svc,
		Environment: env,
		Query:       tagsQuery,
		WindowStart: s,
		WindowEnd:   e,
		SourceRef:   qURL.String(),
		Truncated:   truncated,
		Matches:     matches,
	}, nil
}

// GetTraceSummary fetches and summarizes one OTLP-JSON trace from `/api/traces/{traceID}`
// with span count limits and secret redaction.
func (t *TempoAdapter) GetTraceSummary(ctx context.Context, traceID string) (TraceDetailEvidence, error) {
	if t == nil {
		return TraceDetailEvidence{}, fmt.Errorf("%w: tempo not configured", ErrBackendUnavailable)
	}
	tid, err := ValidateTraceID(traceID)
	if err != nil {
		return TraceDetailEvidence{}, err
	}

	traceURL := fmt.Sprintf("%s/api/traces/%s", t.baseURL, tid)
	qCtx, cancel := context.WithTimeout(ctx, t.bounds.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, traceURL, nil)
	if err != nil {
		return TraceDetailEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}

	var otlpResp struct {
		Batches []struct {
			Resource struct {
				Attributes []otlpKV `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Spans []struct {
					SpanID            string   `json:"spanId"`
					ParentSpanID      string   `json:"parentSpanId"`
					Name              string   `json:"name"`
					Kind              string   `json:"kind"`
					StartTimeUnixNano string   `json:"startTimeUnixNano"`
					EndTimeUnixNano   string   `json:"endTimeUnixNano"`
					Attributes        []otlpKV `json:"attributes"`
					Status            struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"status"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"batches"`
	}
	if err := fetchBoundedJSON(qCtx, t.client, req, &otlpResp); err != nil {
		return TraceDetailEvidence{}, err
	}

	svcSet := make(map[string]struct{})
	spans := make([]TraceSpanSummary, 0)
	totalSpans := 0
	errorSpans := 0
	rootSvc := ""
	rootOp := ""
	truncated := false

	for _, batch := range otlpResp.Batches {
		svcName := extractOTLPAttr(batch.Resource.Attributes, "service.name")
		if svcName != "" {
			svcSet[svcName] = struct{}{}
		}
		for _, ss := range batch.ScopeSpans {
			for _, sp := range ss.Spans {
				totalSpans++
				isErr := strings.Contains(strings.ToUpper(sp.Status.Code), "ERROR")
				if isErr {
					errorSpans++
				}
				if sp.ParentSpanID == "" && rootOp == "" {
					rootSvc = svcName
					rootOp = security.RedactText(sp.Name)
				}
				if len(spans) >= maxSpansPerTrace {
					truncated = true
					continue
				}
				durMs := computeNanoDurationMs(sp.StartTimeUnixNano, sp.EndTimeUnixNano)
				attrs := flattenOTLPAttrs(sp.Attributes)
				spans = append(spans, TraceSpanSummary{
					SpanID:      sp.SpanID,
					ServiceName: svcName,
					Name:        security.RedactText(sp.Name),
					Kind:        sp.Kind,
					StatusCode:  sp.Status.Code,
					StatusMsg:   security.RedactText(sp.Status.Message),
					DurationMs:  durMs,
					Attributes:  security.RedactMap(attrs),
				})
			}
		}
	}

	servicesList := make([]string, 0, len(svcSet))
	for s := range svcSet {
		servicesList = append(servicesList, s)
	}
	sort.Strings(servicesList)

	return TraceDetailEvidence{
		EvidenceID:     stableEvidenceID("trace", tid),
		TraceID:        tid,
		RootService:    rootSvc,
		RootOperation:  rootOp,
		SpanCount:      totalSpans,
		ErrorSpanCount: errorSpans,
		Services:       servicesList,
		DeepLink:       t.BuildTraceDeepLink(tid),
		SourceRef:      traceURL,
		Truncated:      truncated,
		Spans:          spans,
	}, nil
}

type otlpKV struct {
	Key   string `json:"key"`
	Value struct {
		StringValue string `json:"stringValue"`
		IntValue    string `json:"intValue"`
		BoolValue   *bool  `json:"boolValue"`
	} `json:"value"`
}

func extractOTLPAttr(attrs []otlpKV, key string) string {
	for _, a := range attrs {
		if a.Key == key {
			return strings.TrimSpace(a.Value.StringValue)
		}
	}
	return ""
}

func flattenOTLPAttrs(attrs []otlpKV) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]string, len(attrs))
	for i, a := range attrs {
		if i >= 24 {
			break
		}
		switch {
		case a.Value.StringValue != "":
			out[a.Key] = a.Value.StringValue
		case a.Value.IntValue != "":
			out[a.Key] = a.Value.IntValue
		case a.Value.BoolValue != nil:
			out[a.Key] = strconv.FormatBool(*a.Value.BoolValue)
		}
	}
	return out
}

func computeNanoDurationMs(startRaw, endRaw string) float64 {
	startNs, err1 := strconv.ParseInt(startRaw, 10, 64)
	endNs, err2 := strconv.ParseInt(endRaw, 10, 64)
	if err1 != nil || err2 != nil || endNs < startNs {
		return 0
	}
	return float64(endNs-startNs) / float64(time.Millisecond)
}
