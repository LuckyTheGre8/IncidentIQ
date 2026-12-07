package evidence_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
)

func TestScopeWindowTraceAndQueryTemplateGuards(t *testing.T) {
	if _, _, err := evidence.ValidateServiceScope("checkout;drop", "demo"); !errors.Is(err, evidence.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope on bad slug, got %v", err)
	}
	if _, _, err := evidence.ValidateServiceScope("checkout-api", "qa"); !errors.Is(err, evidence.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope on bad env, got %v", err)
	}
	if _, err := evidence.ValidateTraceID("../../etc/passwd"); !errors.Is(err, evidence.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope on path traversal trace_id, got %v", err)
	}
	if tid, err := evidence.ValidateTraceID("0AF7651916CD43DD8448EB211C80319C"); err != nil || tid != "0af7651916cd43dd8448eb211c80319c" {
		t.Fatalf("expected normalized trace_id, got %q err=%v", tid, err)
	}

	now := time.Now().UTC()
	if _, _, err := evidence.ValidateWindow(now, now.Add(-time.Minute), time.Hour); !errors.Is(err, evidence.ErrInvalidWindow) {
		t.Fatalf("expected ErrInvalidWindow when end <= start, got %v", err)
	}
	if _, _, err := evidence.ValidateWindow(now.Add(-8*time.Hour), now, 6*time.Hour); !errors.Is(err, evidence.ErrInvalidWindow) {
		t.Fatalf("expected ErrInvalidWindow when window > maxRange, got %v", err)
	}

	if _, err := evidence.BuildPromQL("arbitrary_user_query", "checkout-api", "demo"); !errors.Is(err, evidence.ErrUnsupportedTemplate) {
		t.Fatalf("expected ErrUnsupportedTemplate, got %v", err)
	}
	q, err := evidence.BuildPromQL(evidence.MetricErrorRate, "checkout-api", "demo")
	if err != nil || !strings.Contains(q, `service_name="checkout-api"`) || !strings.Contains(q, `deployment_environment_name="demo"`) {
		t.Fatalf("unexpected PromQL output: %q err=%v", q, err)
	}

	logQL, err := evidence.BuildLogQL(evidence.LokiQueryOptions{
		ServiceSlug: "checkout-api",
		Environment: "demo",
		TraceID:     "0af7651916cd43dd8448eb211c80319c",
		Severity:    "error",
	})
	if err != nil || !strings.Contains(logQL, `trace_id="0af7651916cd43dd8448eb211c80319c"`) {
		t.Fatalf("unexpected LogQL: %q err=%v", logQL, err)
	}
}

func TestPrometheusAdapterLimitsDownsamplingAndTimeouts(t *testing.T) {
	now := time.Now().UTC()

	// Build 80 sample points to trigger downsampling (>60 max points) and Truncated=true.
	values := make([][]any, 0, 80)
	for i := 0; i < 80; i++ {
		values = append(values, []any{float64(now.Add(-time.Duration(80-i) * time.Minute).Unix()), fmt.Sprintf("%.2f", float64(i)*0.01)})
	}

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "matrix",
				"result": []map[string]any{{
					"metric": map[string]string{"service_name": "checkout-api", "api_token": "prom-secret-token"},
					"values": values,
				}},
			},
		})
	}))
	defer promSrv.Close()

	adapter := evidence.NewPrometheusAdapter(promSrv.URL, evidence.QueryBounds{
		Timeout:    time.Second,
		MaxRange:   6 * time.Hour,
		MaxResults: 10,
	})

	ev, err := adapter.QueryMetricRange(context.Background(), evidence.MetricErrorRate, "checkout-api", "demo", now.Add(-2*time.Hour), now)
	if err != nil {
		t.Fatalf("QueryMetricRange failed: %v", err)
	}
	if !ev.Truncated || len(ev.Series) != 1 || len(ev.Series[0].Samples) != 60 || ev.Series[0].SampleCnt != 80 {
		t.Fatalf("expected truncated downsampled 60 points out of 80, got truncated=%v series=%+v", ev.Truncated, ev.Series)
	}
	if strings.Contains(ev.Series[0].Labels["api_token"], "prom-secret-token") {
		t.Fatalf("prometheus label secret leaked: %v", ev.Series[0].Labels)
	}

	// Slow Prometheus server hits timeout cleanly.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	slowAdapter := evidence.NewPrometheusAdapter(slowSrv.URL, evidence.QueryBounds{Timeout: 100 * time.Millisecond, MaxRange: time.Hour, MaxResults: 10})
	if _, err := slowAdapter.QueryMetricRange(context.Background(), evidence.MetricErrorRate, "checkout-api", "demo", now.Add(-15*time.Minute), now); !errors.Is(err, evidence.ErrBackendUnavailable) {
		t.Fatalf("expected ErrBackendUnavailable on slow Prometheus, got %v", err)
	}
}

func TestLokiAdapterRedactionLineTruncationAndLimitCap(t *testing.T) {
	now := time.Now().UTC()
	longMsg := strings.Repeat("x", 600)

	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "streams",
				"result": []map[string]any{{
					"stream": map[string]string{
						"service_name":                "checkout-api",
						"deployment_environment_name": "demo",
						"secret_header":               "raw-loki-secret-label",
					},
					"values": [][]string{
						{fmt.Sprintf("%d", now.Add(-time.Second).UnixNano()), `{"msg":"auth failed Authorization: Bearer raw-jwt-token password=db-secret-pass","trace_id":"0af7651916cd43dd8448eb211c80319c"}`},
						{fmt.Sprintf("%d", now.Add(-2*time.Second).UnixNano()), longMsg},
						{fmt.Sprintf("%d", now.Add(-3*time.Second).UnixNano()), "third oldest line triggers limit truncation"},
					},
				}},
			},
		})
	}))
	defer lokiSrv.Close()

	adapter := evidence.NewLokiAdapter(lokiSrv.URL, evidence.QueryBounds{Timeout: time.Second, MaxRange: time.Hour, MaxResults: 2})
	ev, err := adapter.QueryLogs(context.Background(), evidence.LokiQueryOptions{
		ServiceSlug: "checkout-api",
		Environment: "demo",
		Start:       now.Add(-10 * time.Minute),
		End:         now,
		Limit:       2,
	})
	if err != nil {
		t.Fatalf("QueryLogs failed: %v", err)
	}
	if !ev.Truncated || len(ev.Entries) != 2 {
		t.Fatalf("expected truncated=true and 2 entries, got truncated=%v len=%d", ev.Truncated, len(ev.Entries))
	}
	if strings.Contains(ev.Entries[0].Line, "raw-jwt-token") || strings.Contains(ev.Entries[0].Line, "db-secret-pass") {
		t.Fatalf("secret leaked in log line: %q", ev.Entries[0].Line)
	}
	if strings.Contains(ev.Entries[0].Labels["secret_header"], "raw-loki-secret-label") {
		t.Fatalf("secret leaked in log stream label: %v", ev.Entries[0].Labels)
	}
	if ev.Entries[0].TraceID != "0af7651916cd43dd8448eb211c80319c" {
		t.Fatalf("expected extracted trace_id, got %q", ev.Entries[0].TraceID)
	}
	if !ev.Entries[1].Truncated || !strings.HasSuffix(ev.Entries[1].Line, "... [truncated]") {
		t.Fatalf("expected long log line truncated marker, got %q", ev.Entries[1].Line)
	}
}

func TestTempoAdapterSearchDetailRedactionAndDeepLinks(t *testing.T) {
	traceID := "0af7651916cd43dd8448eb211c80319c"
	now := time.Now().UTC()

	tempoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/search":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"traces": []map[string]any{
					{
						"traceID":           traceID,
						"rootServiceName":   "checkout-api",
						"rootTraceName":     "POST /checkout",
						"startTimeUnixNano": fmt.Sprintf("%d", now.Add(-time.Minute).UnixNano()),
						"durationMs":        245,
					},
					{
						"traceID":           "11111111111111111111111111111111",
						"rootServiceName":   "checkout-api",
						"rootTraceName":     "GET /health",
						"startTimeUnixNano": fmt.Sprintf("%d", now.Add(-2*time.Minute).UnixNano()),
						"durationMs":        4,
					},
				},
			})
		case "/api/traces/" + traceID:
			spans := make([]map[string]any, 0, 55)
			for i := 0; i < 55; i++ {
				statusCode := "STATUS_CODE_OK"
				if i == 1 {
					statusCode = "STATUS_CODE_ERROR"
				}
				spans = append(spans, map[string]any{
					"spanId": fmt.Sprintf("%016x", i+1),
					"parentSpanId": func() string {
						if i == 0 {
							return ""
						}
						return "0000000000000001"
					}(),
					"name":              fmt.Sprintf("op-%d", i),
					"startTimeUnixNano": "1000000000",
					"endTimeUnixNano":   "1050000000",
					"attributes": []map[string]any{
						{"key": "db.password", "value": map[string]any{"stringValue": "super-secret-db-pass"}},
						{"key": "http.route", "value": map[string]any{"stringValue": "/checkout"}},
					},
					"status": map[string]any{"code": statusCode, "message": "Authorization: Bearer secret-span-jwt"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"batches": []map[string]any{{
					"resource": map[string]any{
						"attributes": []map[string]any{
							{"key": "service.name", "value": map[string]any{"stringValue": "checkout-api"}},
						},
					},
					"scopeSpans": []map[string]any{{"spans": spans}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tempoSrv.Close()

	adapter := evidence.NewTempoAdapter(tempoSrv.URL, "https://grafana.example.local", evidence.QueryBounds{Timeout: time.Second, MaxRange: time.Hour, MaxResults: 1})
	searchEv, err := adapter.SearchTraces(context.Background(), evidence.TraceSearchQuery{
		ServiceSlug: "checkout-api",
		Environment: "demo",
		Start:       now.Add(-15 * time.Minute),
		End:         now,
		Limit:       1,
	})
	if err != nil {
		t.Fatalf("SearchTraces failed: %v", err)
	}
	if !searchEv.Truncated || len(searchEv.Matches) != 1 || !strings.Contains(searchEv.Matches[0].DeepLink, "grafana.example.local") {
		t.Fatalf("unexpected Tempo search evidence: %+v", searchEv)
	}

	det, err := adapter.GetTraceSummary(context.Background(), traceID)
	if err != nil {
		t.Fatalf("GetTraceSummary failed: %v", err)
	}
	if !det.Truncated || det.SpanCount != 55 || len(det.Spans) != 50 || det.ErrorSpanCount != 1 {
		t.Fatalf("expected 55 total spans capped to 50 with 1 error span, got %+v", det)
	}
	if strings.Contains(det.Spans[1].Attributes["db.password"], "super-secret-db-pass") || strings.Contains(det.Spans[1].StatusMsg, "secret-span-jwt") {
		t.Fatalf("span secret leaked: %+v", det.Spans[1])
	}
}
