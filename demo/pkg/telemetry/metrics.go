package telemetry

import (
	"fmt"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Instruments holds low-cardinality OTel metric instruments for demo services.
type Instruments struct {
	RequestsTotal   metric.Int64Counter
	RequestDuration metric.Float64Histogram
	OrdersProcessed metric.Int64Counter
}

func newInstruments(meter metric.Meter) (*Instruments, error) {
	reqTotal, err := meter.Int64Counter(
		"demo.http.requests_total",
		metric.WithDescription("Total HTTP requests handled by the demo service"),
	)
	if err != nil {
		return nil, fmt.Errorf("create requests_total counter: %w", err)
	}

	reqDur, err := meter.Float64Histogram(
		"demo.http.request_duration_ms",
		metric.WithDescription("HTTP request duration in milliseconds"),
		metric.WithUnit("ms"),
	)
	if err != nil {
		return nil, fmt.Errorf("create request_duration_ms histogram: %w", err)
	}

	ordersTotal, err := meter.Int64Counter(
		"demo.orders.processed_total",
		metric.WithDescription("Total orders processed by outcome"),
	)
	if err != nil {
		return nil, fmt.Errorf("create orders.processed_total counter: %w", err)
	}

	return &Instruments{
		RequestsTotal:   reqTotal,
		RequestDuration: reqDur,
		OrdersProcessed: ordersTotal,
	}, nil
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func statusClass(code int) string {
	switch {
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	default:
		return "2xx"
	}
}

func (r *Runtime) observeHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		sw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, req)

		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		attrs := metric.WithAttributes(
			attribute.String("service.name", r.serviceName),
			attribute.String("deployment.environment", r.environment),
			attribute.String("http.request.method", req.Method),
			attribute.String("http.route", req.URL.Path),
			attribute.String("status_class", statusClass(sw.status)),
		)
		if r.Metrics != nil {
			r.Metrics.RequestsTotal.Add(req.Context(), 1, attrs)
			r.Metrics.RequestDuration.Record(req.Context(), elapsedMs, attrs)
		}
		if r.Logger != nil && req.URL.Path != "/healthz" {
			r.Logger.InfoContext(req.Context(), "http_request_completed",
				"http.method", req.Method,
				"http.path", req.URL.Path,
				"http.status", sw.status,
				"duration_ms", elapsedMs,
			)
		}
	})
}
