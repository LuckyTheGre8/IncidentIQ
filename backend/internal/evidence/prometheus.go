package evidence

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
)

const (
	MetricErrorRate    = "error_rate"
	MetricRequestRate  = "request_rate"
	MetricLatencyP95   = "latency_p95"
	MetricInFlight     = "in_flight"
	MetricAvailability = "availability"
	MetricHeapBytes    = "heap_bytes"
	MetricGoroutines   = "goroutines"

	maxPromPointsPerSeries = 60
	maxPromSeries          = 10
	minPromStep            = 15 * time.Second
)

// MetricSample represents a timestamped floating-point observation in a bounded series.
type MetricSample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     float64   `json:"value"`
}

// MetricSeries summarizes one time series returned by Prometheus.
type MetricSeries struct {
	Labels    map[string]string `json:"labels"`
	Min       float64           `json:"min"`
	Max       float64           `json:"max"`
	Latest    float64           `json:"latest"`
	Mean      float64           `json:"mean"`
	SampleCnt int               `json:"sample_count"`
	Samples   []MetricSample    `json:"samples"`
}

// MetricEvidence describes a bounded Prometheus query result with query & source provenance.
type MetricEvidence struct {
	EvidenceID  string         `json:"evidence_id"`
	Template    string         `json:"template"`
	PromQL      string         `json:"promql"`
	ServiceSlug string         `json:"service_slug"`
	Environment string         `json:"environment"`
	WindowStart time.Time      `json:"window_start"`
	WindowEnd   time.Time      `json:"window_end"`
	StepSeconds int            `json:"step_seconds"`
	SourceRef   string         `json:"source_ref"`
	Truncated   bool           `json:"truncated"`
	Series      []MetricSeries `json:"series"`
}

// PrometheusAdapter executes allowlisted, strictly bounded range queries against Prometheus HTTP API.
type PrometheusAdapter struct {
	baseURL string
	bounds  QueryBounds
	client  *http.Client
}

// NewPrometheusAdapter creates a bounded Prometheus adapter. Empty baseURL returns nil.
func NewPrometheusAdapter(baseURL string, bounds QueryBounds) *PrometheusAdapter {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil
	}
	normBounds := NormalizeBounds(bounds)
	return &PrometheusAdapter{
		baseURL: trimmed,
		bounds:  normBounds,
		client:  newBoundedHTTPClient(normBounds.Timeout),
	}
}

// BuildPromQL constructs an allowlisted PromQL query strictly parameterized by validated service and env.
func BuildPromQL(template, serviceSlug, env string) (string, error) {
	svc, normEnv, err := ValidateServiceScope(serviceSlug, env)
	if err != nil {
		return "", err
	}

	selector := fmt.Sprintf(`service_name=%q,deployment_environment_name=%q`, svc, normEnv)
	switch template {
	case MetricErrorRate:
		return fmt.Sprintf(
			`(sum by (service_name, deployment_environment_name) (rate(demo_http_requests_total{%s,status_class="5xx"}[2m])) / clamp_min(sum by (service_name, deployment_environment_name) (rate(demo_http_requests_total{%s}[2m])), 0.001))`,
			selector, selector,
		), nil
	case MetricRequestRate:
		return fmt.Sprintf(`sum by (service_name, deployment_environment_name) (rate(demo_http_requests_total{%s}[2m]))`, selector), nil
	case MetricLatencyP95:
		return fmt.Sprintf(`histogram_quantile(0.95, sum by (le, service_name, deployment_environment_name) (rate(demo_http_request_duration_ms_bucket{%s}[5m])))`, selector), nil
	case MetricInFlight:
		return fmt.Sprintf(`sum by (service_name, deployment_environment_name) (demo_http_in_flight_requests{%s})`, selector), nil
	case MetricAvailability:
		return fmt.Sprintf(`min by (service_name, deployment_environment_name) (demo_service_available{%s})`, selector), nil
	case MetricHeapBytes:
		return fmt.Sprintf(`max by (service_name, deployment_environment_name) (demo_runtime_heap_alloc_bytes{%s})`, selector), nil
	case MetricGoroutines:
		return fmt.Sprintf(`max by (service_name, deployment_environment_name) (demo_runtime_goroutines{%s})`, selector), nil
	default:
		return "", fmt.Errorf("%w: metric template %q", ErrUnsupportedTemplate, template)
	}
}

// QueryMetricRange queries Prometheus `/api/v1/query_range` using an allowlisted template and window.
func (p *PrometheusAdapter) QueryMetricRange(
	ctx context.Context,
	template, serviceSlug, env string,
	start, end time.Time,
) (MetricEvidence, error) {
	if p == nil {
		return MetricEvidence{}, fmt.Errorf("%w: prometheus not configured", ErrBackendUnavailable)
	}
	s, e, err := ValidateWindow(start, end, p.bounds.MaxRange)
	if err != nil {
		return MetricEvidence{}, err
	}
	promQL, err := BuildPromQL(template, serviceSlug, env)
	if err != nil {
		return MetricEvidence{}, err
	}

	step := computeStep(s, e)
	qURL, err := url.Parse(p.baseURL + "/api/v1/query_range")
	if err != nil {
		return MetricEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	q := qURL.Query()
	q.Set("query", promQL)
	q.Set("start", strconv.FormatInt(s.Unix(), 10))
	q.Set("end", strconv.FormatInt(e.Unix(), 10))
	q.Set("step", fmt.Sprintf("%ds", int(step.Seconds())))
	qURL.RawQuery = q.Encode()

	qCtx, cancel := context.WithTimeout(ctx, p.bounds.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, qURL.String(), nil)
	if err != nil {
		return MetricEvidence{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}

	var apiResp struct {
		Status    string `json:"status"`
		Error     string `json:"error"`
		ErrorType string `json:"errorType"`
		Data      struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Values [][]any           `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := fetchBoundedJSON(qCtx, p.client, req, &apiResp); err != nil {
		return MetricEvidence{}, err
	}
	if apiResp.Status != "success" {
		return MetricEvidence{}, fmt.Errorf("%w: prometheus status=%s %s", ErrBackendUnavailable, apiResp.Status, security.RedactText(apiResp.Error))
	}

	seriesCap := maxPromSeries
	if p.bounds.MaxResults < seriesCap {
		seriesCap = p.bounds.MaxResults
	}

	truncated := false
	rawSeries := apiResp.Data.Result
	if len(rawSeries) > seriesCap {
		rawSeries = rawSeries[:seriesCap]
		truncated = true
	}

	series := make([]MetricSeries, 0, len(rawSeries))
	for _, rs := range rawSeries {
		ms, serTrunc := summarizeSeries(security.RedactMap(rs.Metric), rs.Values, maxPromPointsPerSeries)
		if serTrunc {
			truncated = true
		}
		series = append(series, ms)
	}

	normSlug, normEnv, _ := ValidateServiceScope(serviceSlug, env)
	return MetricEvidence{
		EvidenceID:  stableEvidenceID("prom", fmt.Sprintf("%s|%s|%s|%d|%d", template, normSlug, normEnv, s.Unix(), e.Unix())),
		Template:    template,
		PromQL:      promQL,
		ServiceSlug: normSlug,
		Environment: normEnv,
		WindowStart: s,
		WindowEnd:   e,
		StepSeconds: int(step.Seconds()),
		SourceRef:   fmt.Sprintf("%s/graph?g0.expr=%s&g0.range_input=%ds&g0.end_input=%s", p.baseURL, url.QueryEscape(promQL), int(e.Sub(s).Seconds()), url.QueryEscape(e.Format(time.RFC3339))),
		Truncated:   truncated,
		Series:      series,
	}, nil
}

func computeStep(start, end time.Time) time.Duration {
	dur := end.Sub(start)
	step := dur / maxPromPointsPerSeries
	if step < minPromStep {
		step = minPromStep
	}
	return step.Round(time.Second)
}

func summarizeSeries(labels map[string]string, rawValues [][]any, maxPoints int) (MetricSeries, bool) {
	if labels == nil {
		labels = map[string]string{}
	}
	samples := make([]MetricSample, 0, len(rawValues))
	for _, pair := range rawValues {
		if len(pair) != 2 {
			continue
		}
		tsFloat, okTS := pair[0].(float64)
		valStr, okVal := pair[1].(string)
		if !okTS || !okVal {
			continue
		}
		v, err := strconv.ParseFloat(valStr, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		samples = append(samples, MetricSample{
			Timestamp: time.Unix(int64(tsFloat), 0).UTC(),
			Value:     v,
		})
	}

	sort.Slice(samples, func(i, j int) bool {
		return samples[i].Timestamp.Before(samples[j].Timestamp)
	})

	if len(samples) == 0 {
		return MetricSeries{Labels: labels, Samples: []MetricSample{}}, false
	}

	minVal, maxVal, sumVal := samples[0].Value, samples[0].Value, 0.0
	for _, s := range samples {
		if s.Value < minVal {
			minVal = s.Value
		}
		if s.Value > maxVal {
			maxVal = s.Value
		}
		sumVal += s.Value
	}
	meanVal := sumVal / float64(len(samples))
	latestVal := samples[len(samples)-1].Value
	totalCount := len(samples)

	truncated := false
	if totalCount > maxPoints {
		samples = downsampleSamples(samples, maxPoints)
		truncated = true
	}

	return MetricSeries{
		Labels:    labels,
		Min:       minVal,
		Max:       maxVal,
		Latest:    latestVal,
		Mean:      meanVal,
		SampleCnt: totalCount,
		Samples:   samples,
	}, truncated
}

func downsampleSamples(samples []MetricSample, maxPoints int) []MetricSample {
	if len(samples) <= maxPoints || maxPoints <= 1 {
		return samples
	}
	out := make([]MetricSample, 0, maxPoints)
	step := float64(len(samples)-1) / float64(maxPoints-1)
	for i := 0; i < maxPoints; i++ {
		idx := int(math.Round(float64(i) * step))
		if idx >= len(samples) {
			idx = len(samples) - 1
		}
		out = append(out, samples[idx])
	}
	return out
}
