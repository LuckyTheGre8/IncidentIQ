package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/checkoutapi"
	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/ordersvc"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) Lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw := strings.TrimSpace(s.buf.String())
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

func TestHealthyTrafficAndCorrelatedTelemetryContract(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Mock OTLP/HTTP collector endpoint receiving /v1/traces, /v1/metrics, /v1/logs.
	var otlpMu sync.Mutex
	otlpHits := map[string]int{}
	otlpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			otlpMu.Lock()
			otlpHits[r.URL.Path]++
			otlpMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpServer.Close()

	ordersSpans := tracetest.NewSpanRecorder()
	checkoutSpans := tracetest.NewSpanRecorder()
	ordersMetrics := sdkmetric.NewManualReader()
	checkoutMetrics := sdkmetric.NewManualReader()
	ordersLogs := &syncBuffer{}
	checkoutLogs := &syncBuffer{}

	ordersRT, err := telemetry.Setup(ctx, telemetry.Config{
		ServiceName:       "orders-service",
		ServiceNamespace:  "incidentiq-demo",
		ServiceVersion:    "0.1.0",
		Environment:       "demo",
		DeploymentID:      "deploy-smoke-001",
		CommitSHA:         "deadbeef",
		OwnerTeam:         "demo-platform",
		OTLPEndpoint:      otlpServer.URL,
		LogWriter:         ordersLogs,
		ExtraSpanProc:     ordersSpans,
		ExtraMetricReader: ordersMetrics,
	})
	if err != nil {
		t.Fatalf("setup orders telemetry: %v", err)
	}

	checkoutRT, err := telemetry.Setup(ctx, telemetry.Config{
		ServiceName:       "checkout-api",
		ServiceNamespace:  "incidentiq-demo",
		ServiceVersion:    "0.1.0",
		Environment:       "demo",
		DeploymentID:      "deploy-smoke-001",
		CommitSHA:         "deadbeef",
		OwnerTeam:         "demo-platform",
		OTLPEndpoint:      otlpServer.URL,
		LogWriter:         checkoutLogs,
		ExtraSpanProc:     checkoutSpans,
		ExtraMetricReader: checkoutMetrics,
	})
	if err != nil {
		t.Fatalf("setup checkout telemetry: %v", err)
	}

	ordersRT.EmitDeploymentMarker(ctx)
	checkoutRT.EmitDeploymentMarker(ctx)

	ordersSrv := httptest.NewServer(ordersvc.NewServer(ordersvc.NewMemoryStore(ordersRT.Tracer), ordersRT))
	defer ordersSrv.Close()

	checkoutSrv := httptest.NewServer(checkoutapi.NewServer(ordersSrv.URL, checkoutRT.NewHTTPClient(5*time.Second), checkoutRT))
	defer checkoutSrv.Close()

	client := checkoutSrv.Client()

	// 1. Verify readiness and metadata endpoints on both services.
	for _, tc := range []struct {
		url         string
		wantService string
	}{
		{ordersSrv.URL + "/metadata", "orders-service"},
		{checkoutSrv.URL + "/metadata", "checkout-api"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.url, err)
		}
		var meta telemetry.ServiceMetadata
		if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("decode metadata %s: %v", tc.url, err)
		}
		_ = resp.Body.Close()
		if meta.ServiceName != tc.wantService || meta.Environment != "demo" || meta.DeploymentID != "deploy-smoke-001" || meta.ContractVersion != "v1" {
			t.Fatalf("unexpected metadata from %s: %+v", tc.url, meta)
		}
	}

	// 2. Drive deterministic healthy checkout traffic (5 orders).
	const totalOrders = 5
	for i := 0; i < totalOrders; i++ {
		payload := []byte(`{"item_id":"sku-widget","quantity":2}`)
		resp, err := client.Post(checkoutSrv.URL+"/api/checkout", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("checkout %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("checkout %d expected 201, got %d", i, resp.StatusCode)
		}
	}

	listResp, err := client.Get(checkoutSrv.URL + "/api/orders")
	if err != nil {
		t.Fatalf("GET /api/orders failed: %v", err)
	}
	var listed struct {
		Items []ordersvc.Order `json:"items"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listed); err != nil {
		_ = listResp.Body.Close()
		t.Fatalf("decode /api/orders: %v", err)
	}
	_ = listResp.Body.Close()
	if len(listed.Items) != totalOrders {
		t.Fatalf("expected %d listed orders, got %d", totalOrders, len(listed.Items))
	}

	// 3. Collect manual metric snapshots BEFORE shutdown, then flush OTLP exporters via Shutdown.
	var checkoutRM, ordersRM metricdata.ResourceMetrics
	if err := checkoutMetrics.Collect(ctx, &checkoutRM); err != nil {
		t.Fatalf("collect checkout metrics: %v", err)
	}
	if err := ordersMetrics.Collect(ctx, &ordersRM); err != nil {
		t.Fatalf("collect orders metrics: %v", err)
	}

	if err := checkoutRT.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown checkout telemetry: %v", err)
	}
	if err := ordersRT.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown orders telemetry: %v", err)
	}

	// 4. Assert trace context crossed service boundaries with matching TraceIDs and parent linkage.
	cEnded := checkoutSpans.Ended()
	oEnded := ordersSpans.Ended()

	checkoutTraceIDs := make(map[string]bool)
	for _, sp := range cEnded {
		if sp.Name() == "POST /api/checkout" {
			checkoutTraceIDs[sp.SpanContext().TraceID().String()] = true
		}
		assertResourceAttr(t, sp.Resource().Attributes(), "deployment.environment.name", "demo")
		assertResourceAttr(t, sp.Resource().Attributes(), "deployment.id", "deploy-smoke-001")
	}
	if len(checkoutTraceIDs) != totalOrders {
		t.Fatalf("expected %d distinct checkout trace IDs, got %d", totalOrders, len(checkoutTraceIDs))
	}

	matchedOrdersTraces := 0
	for _, sp := range oEnded {
		if sp.Name() == "POST /orders" {
			tid := sp.SpanContext().TraceID().String()
			if !checkoutTraceIDs[tid] {
				t.Fatalf("orders-service span trace_id %s not found in checkout-api spans (context propagation broken)", tid)
			}
			if !sp.Parent().IsValid() {
				t.Fatalf("orders-service POST /orders span missing parent span context")
			}
			matchedOrdersTraces++
		}
	}
	if matchedOrdersTraces != totalOrders {
		t.Fatalf("expected %d cross-service POST /orders spans, got %d", totalOrders, matchedOrdersTraces)
	}

	// 5. Assert correlated JSON logs include trace_id, span_id, and consistent service/deployment metadata.
	assertCorrelatedLogs(t, "checkout-api", checkoutLogs.Lines(), checkoutTraceIDs)
	assertCorrelatedLogs(t, "orders-service", ordersLogs.Lines(), checkoutTraceIDs)

	// 6. Assert low-cardinality RED + saturation metrics & exact processed order counts.
	assertOrdersMetricCount(t, "checkout-api", checkoutRM, totalOrders)
	assertOrdersMetricCount(t, "orders-service", ordersRM, totalOrders)
	assertMetricFamilyPresent(t, "checkout-api", checkoutRM, []string{
		"demo.http.requests_total",
		"demo.http.request_duration_ms",
		"demo.http.in_flight_requests",
		"demo.service.up",
		"demo.service.available",
		"demo.runtime.goroutines",
		"demo.runtime.heap_alloc_bytes",
	})

	// 7. Assert OTLP/HTTP endpoints received traces, metrics, and logs.
	otlpMu.Lock()
	defer otlpMu.Unlock()
	for _, path := range []string{"/v1/traces", "/v1/metrics", "/v1/logs"} {
		if otlpHits[path] == 0 {
			t.Fatalf("expected OTLP collector endpoint %s to receive payloads, got 0 hits (hits=%v)", path, otlpHits)
		}
	}
}

func assertResourceAttr(t *testing.T, attrs []attribute.KeyValue, key, want string) {
	t.Helper()
	for _, kv := range attrs {
		if string(kv.Key) == key {
			if kv.Value.AsString() != want {
				t.Fatalf("resource attribute %s=%q, want %q", key, kv.Value.AsString(), want)
			}
			return
		}
	}
	t.Fatalf("missing resource attribute %s", key)
}

func assertCorrelatedLogs(t *testing.T, expectedService string, lines []string, expectedTraces map[string]bool) {
	t.Helper()
	if len(lines) == 0 {
		t.Fatalf("expected structured logs for %s, got 0 lines", expectedService)
	}
	matchedRequestLog := 0
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("%s invalid JSON log line %q: %v", expectedService, line, err)
		}
		if entry["service.name"] != expectedService || entry["deployment.environment"] != "demo" || entry["deployment.id"] != "deploy-smoke-001" {
			t.Fatalf("%s log missing consistent metadata: %v", expectedService, entry)
		}
		tid, _ := entry["trace_id"].(string)
		sid, _ := entry["span_id"].(string)
		if tid == "" || sid == "" {
			t.Fatalf("%s log missing trace_id/span_id correlation fields: %v", expectedService, entry)
		}
		if msg, _ := entry["msg"].(string); msg == "checkout completed" || msg == "order confirmed" {
			if !expectedTraces[tid] {
				t.Fatalf("%s log trace_id %q does not match checkout trace IDs", expectedService, tid)
			}
			matchedRequestLog++
		}
	}
	if matchedRequestLog == 0 {
		t.Fatalf("expected correlated domain logs for %s, found none", expectedService)
	}
}

func assertOrdersMetricCount(t *testing.T, svcName string, rm metricdata.ResourceMetrics, want int64) {
	t.Helper()
	var got int64
	found := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "demo.orders.processed_total" {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					t.Fatalf("%s metric data unexpected type %T", svcName, m.Data)
				}
				for _, dp := range sum.DataPoints {
					for _, attr := range dp.Attributes.ToSlice() {
						k := string(attr.Key)
						if k == "trace_id" || k == "span_id" || k == "order_id" || k == "request_id" {
							t.Fatalf("%s metric leaked high-cardinality attribute %q", svcName, k)
						}
					}
					got += dp.Value
					found = true
				}
			}
		}
	}
	if !found || got != want {
		t.Fatalf("%s demo.orders.processed_total got=%d (found=%v), want=%d", svcName, got, found, want)
	}
}

func assertMetricFamilyPresent(t *testing.T, svcName string, rm metricdata.ResourceMetrics, required []string) {
	t.Helper()
	seen := make(map[string]bool)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
		}
	}
	for _, name := range required {
		if !seen[name] {
			t.Fatalf("%s missing expected RED/saturation metric %q", svcName, name)
		}
	}
}
