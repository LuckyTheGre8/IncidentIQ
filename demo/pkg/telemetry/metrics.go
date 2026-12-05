package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Instruments holds low-cardinality OTel RED and resource saturation metrics.
type Instruments struct {
	RequestsTotal   metric.Int64Counter
	RequestDuration metric.Float64Histogram
	InFlight        metric.Int64UpDownCounter
	OrdersProcessed metric.Int64Counter
	ServiceUp       metric.Int64Gauge

	ready atomic.Int64
}

func newInstruments(meter metric.Meter, serviceName, env string) (*Instruments, error) {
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

	inFlight, err := meter.Int64UpDownCounter(
		"demo.http.in_flight_requests",
		metric.WithDescription("Current number of in-flight HTTP requests (request saturation)"),
	)
	if err != nil {
		return nil, fmt.Errorf("create in_flight_requests counter: %w", err)
	}

	ordersTotal, err := meter.Int64Counter(
		"demo.orders.processed_total",
		metric.WithDescription("Total orders processed by outcome"),
	)
	if err != nil {
		return nil, fmt.Errorf("create orders.processed_total counter: %w", err)
	}

	svcUp, err := meter.Int64Gauge(
		"demo.service.up",
		metric.WithDescription("Service availability status (1=up, 0=draining)"),
	)
	if err != nil {
		return nil, fmt.Errorf("create service.up gauge: %w", err)
	}

	inst := &Instruments{
		RequestsTotal:   reqTotal,
		RequestDuration: reqDur,
		InFlight:        inFlight,
		OrdersProcessed: ordersTotal,
		ServiceUp:       svcUp,
	}
	inst.ready.Store(1)

	baseAttrs := metric.WithAttributes(
		attribute.String("service.name", serviceName),
		attribute.String("deployment.environment", env),
	)

	if _, err := meter.Int64ObservableGauge(
		"demo.runtime.goroutines",
		metric.WithDescription("Number of active Go goroutines (concurrency saturation)"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(int64(runtime.NumGoroutine()), baseAttrs)
			return nil
		}),
	); err != nil {
		return nil, fmt.Errorf("register goroutines gauge: %w", err)
	}

	if _, err := meter.Int64ObservableGauge(
		"demo.runtime.heap_alloc_bytes",
		metric.WithDescription("Allocated heap memory in bytes (memory saturation)"),
		metric.WithUnit("By"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			o.Observe(int64(ms.HeapAlloc), baseAttrs)
			return nil
		}),
	); err != nil {
		return nil, fmt.Errorf("register heap_alloc_bytes gauge: %w", err)
	}

	if _, err := meter.Int64ObservableGauge(
		"demo.service.available",
		metric.WithDescription("Observable service availability indicator (1=available, 0=shutting_down)"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(inst.ready.Load(), baseAttrs)
			return nil
		}),
	); err != nil {
		return nil, fmt.Errorf("register service.available gauge: %w", err)
	}

	return inst, nil
}

// SetAvailable updates the observable service availability state.
func (i *Instruments) SetAvailable(ctx context.Context, serviceName, env string, available bool) {
	if i == nil {
		return
	}
	var val int64
	if available {
		val = 1
	}
	i.ready.Store(val)
	if i.ServiceUp != nil {
		i.ServiceUp.Record(ctx, val, metric.WithAttributes(
			attribute.String("service.name", serviceName),
			attribute.String("deployment.environment", env),
		))
	}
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
		inFlightAttrs := metric.WithAttributes(
			attribute.String("service.name", r.serviceName),
			attribute.String("deployment.environment", r.environment),
			attribute.String("http.route", req.URL.Path),
		)
		if r.Metrics != nil {
			r.Metrics.InFlight.Add(req.Context(), 1, inFlightAttrs)
			defer r.Metrics.InFlight.Add(req.Context(), -1, inFlightAttrs)
		}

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
