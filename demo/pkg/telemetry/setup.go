package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
)

// Config configures OpenTelemetry SDK pipelines for a demo service.
type Config struct {
	ServiceName    string
	ServiceVersion string
	Environment    string
	OTLPEndpoint   string
	ExtraSpanProc  sdktrace.SpanProcessor
}

// Runtime holds initialized OpenTelemetry providers and shutdown hooks.
type Runtime struct {
	TracerProvider *sdktrace.TracerProvider
	Propagator     propagation.TextMapPropagator
	Tracer         trace.Tracer
}

// Setup initializes OpenTelemetry tracing and W3C trace context propagation.
func Setup(ctx context.Context, cfg Config) (*Runtime, error) {
	if strings.TrimSpace(cfg.ServiceName) == "" {
		return nil, errors.New("ServiceName is required")
	}
	if cfg.ServiceVersion == "" {
		cfg.ServiceVersion = "0.1.0"
	}
	if cfg.Environment == "" {
		cfg.Environment = "demo"
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceVersion(cfg.ServiceVersion),
			attribute.String("deployment.environment.name", cfg.Environment),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create otel resource: %w", err)
	}

	tpOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	}

	if endpoint := strings.TrimSpace(cfg.OTLPEndpoint); endpoint != "" {
		expOpts := []otlptracehttp.Option{}
		if strings.HasPrefix(endpoint, "http://") {
			expOpts = append(expOpts, otlptracehttp.WithEndpointURL(endpoint), otlptracehttp.WithInsecure())
		} else if strings.HasPrefix(endpoint, "https://") {
			expOpts = append(expOpts, otlptracehttp.WithEndpointURL(endpoint))
		} else {
			expOpts = append(expOpts, otlpTraceEndpointOption(endpoint)...)
		}
		exp, err := otlptracehttp.New(ctx, expOpts...)
		if err != nil {
			return nil, fmt.Errorf("create otlp trace exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(exp))
	}

	if cfg.ExtraSpanProc != nil {
		tpOpts = append(tpOpts, sdktrace.WithSpanProcessor(cfg.ExtraSpanProc))
	}

	tp := sdktrace.NewTracerProvider(tpOpts...)
	prop := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	)
	otel.SetTextMapPropagator(prop)

	return &Runtime{
		TracerProvider: tp,
		Propagator:     prop,
		Tracer:         tp.Tracer(cfg.ServiceName),
	}, nil
}

func otlpTraceEndpointOption(endpoint string) []otlptracehttp.Option {
	return []otlptracehttp.Option{
		otlptracehttp.WithEndpoint(endpoint),
		otlptracehttp.WithInsecure(),
	}
}

// Shutdown flushes and shuts down OpenTelemetry providers cleanly.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil || r.TracerProvider == nil {
		return nil
	}
	return r.TracerProvider.Shutdown(ctx)
}

// WrapHandler instruments an HTTP handler with OTel server spans and trace context extraction.
func (r *Runtime) WrapHandler(operation string, h http.Handler) http.Handler {
	return otelhttp.NewHandler(
		h,
		operation,
		otelhttp.WithTracerProvider(r.TracerProvider),
		otelhttp.WithPropagators(r.Propagator),
		otelhttp.WithSpanNameFormatter(func(_ string, req *http.Request) string {
			return req.Method + " " + req.URL.Path
		}),
	)
}

// NewHTTPClient constructs an *http.Client that creates client spans and injects W3C traceparent headers.
func (r *Runtime) NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: otelhttp.NewTransport(
			http.DefaultTransport,
			otelhttp.WithTracerProvider(r.TracerProvider),
			otelhttp.WithPropagators(r.Propagator),
		),
	}
}
