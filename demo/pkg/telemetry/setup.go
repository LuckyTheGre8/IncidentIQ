package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
)

// Config configures OpenTelemetry SDK pipelines (traces, metrics, logs) for a demo service.
type Config struct {
	ServiceName       string
	ServiceNamespace  string
	ServiceVersion    string
	Environment       string
	DeploymentID      string
	CommitSHA         string
	OwnerTeam         string
	OTLPEndpoint      string
	LogWriter         io.Writer
	ExtraSpanProc     sdktrace.SpanProcessor
	ExtraMetricReader sdkmetric.Reader
	ExtraLogProc      sdklog.Processor
}

// Runtime holds initialized OpenTelemetry providers, correlated logger, metrics, and shutdown hooks.
type Runtime struct {
	TracerProvider *sdktrace.TracerProvider
	MeterProvider  *sdkmetric.MeterProvider
	LoggerProvider *sdklog.LoggerProvider
	Propagator     propagation.TextMapPropagator
	Tracer         trace.Tracer
	Meter          metric.Meter
	Metrics        *Instruments
	Logger         *slog.Logger

	serviceName string
	environment string
	metadata    ServiceMetadata
}

// Setup initializes OpenTelemetry tracing, metrics, correlated JSON logs, and W3C propagation.
func Setup(ctx context.Context, cfg Config) (*Runtime, error) {
	if strings.TrimSpace(cfg.ServiceName) == "" {
		return nil, errors.New("ServiceName is required")
	}
	if cfg.ServiceNamespace == "" {
		cfg.ServiceNamespace = "incidentiq-demo"
	}
	if cfg.ServiceVersion == "" {
		cfg.ServiceVersion = "0.1.0"
	}
	if cfg.Environment == "" {
		cfg.Environment = "demo"
	}
	if cfg.DeploymentID == "" {
		cfg.DeploymentID = "deploy-local-001"
	}
	if cfg.CommitSHA == "" {
		cfg.CommitSHA = "local-dev"
	}
	if cfg.OwnerTeam == "" {
		cfg.OwnerTeam = "demo-platform"
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceNamespace(cfg.ServiceNamespace),
			semconv.ServiceVersion(cfg.ServiceVersion),
			attribute.String("deployment.environment.name", cfg.Environment),
			attribute.String("deployment.id", cfg.DeploymentID),
			attribute.String("vcs.commit.sha", cfg.CommitSHA),
			attribute.String("service.owner", cfg.OwnerTeam),
			attribute.String("telemetry.contract.version", ContractVersion),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create otel resource: %w", err)
	}

	endpoint := strings.TrimSpace(cfg.OTLPEndpoint)

	// 1. Tracing
	tpOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	}
	if endpoint != "" {
		exp, err := newTraceExporter(ctx, endpoint)
		if err != nil {
			return nil, fmt.Errorf("create otlp trace exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(exp))
	}
	if cfg.ExtraSpanProc != nil {
		tpOpts = append(tpOpts, sdktrace.WithSpanProcessor(cfg.ExtraSpanProc))
	}
	tp := sdktrace.NewTracerProvider(tpOpts...)

	// 2. Metrics
	mpOpts := []sdkmetric.Option{sdkmetric.WithResource(res)}
	if endpoint != "" {
		mexp, err := newMetricExporter(ctx, endpoint)
		if err != nil {
			_ = tp.Shutdown(ctx)
			return nil, fmt.Errorf("create otlp metric exporter: %w", err)
		}
		mpOpts = append(mpOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(mexp, sdkmetric.WithInterval(10*time.Second))))
	}
	if cfg.ExtraMetricReader != nil {
		mpOpts = append(mpOpts, sdkmetric.WithReader(cfg.ExtraMetricReader))
	}
	mp := sdkmetric.NewMeterProvider(mpOpts...)
	meter := mp.Meter(cfg.ServiceName)
	instruments, err := newInstruments(meter, cfg.ServiceName, cfg.Environment)
	if err != nil {
		_ = mp.Shutdown(ctx)
		_ = tp.Shutdown(ctx)
		return nil, err
	}
	instruments.SetAvailable(ctx, cfg.ServiceName, cfg.Environment, true)

	// 3. Correlated Logs
	lpOpts := []sdklog.LoggerProviderOption{sdklog.WithResource(res)}
	if endpoint != "" {
		lexp, err := newLogExporter(ctx, endpoint)
		if err != nil {
			_ = mp.Shutdown(ctx)
			_ = tp.Shutdown(ctx)
			return nil, fmt.Errorf("create otlp log exporter: %w", err)
		}
		lpOpts = append(lpOpts, sdklog.WithProcessor(sdklog.NewBatchProcessor(lexp)))
	}
	if cfg.ExtraLogProc != nil {
		lpOpts = append(lpOpts, sdklog.WithProcessor(cfg.ExtraLogProc))
	}
	lp := sdklog.NewLoggerProvider(lpOpts...)

	prop := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	)
	otel.SetTextMapPropagator(prop)

	return &Runtime{
		TracerProvider: tp,
		MeterProvider:  mp,
		LoggerProvider: lp,
		Propagator:     prop,
		Tracer:         tp.Tracer(cfg.ServiceName),
		Meter:          meter,
		Metrics:        instruments,
		Logger:         newCorrelatedLogger(cfg.LogWriter, lp, cfg),
		serviceName:    cfg.ServiceName,
		environment:    cfg.Environment,
		metadata:       buildMetadata(cfg),
	}, nil
}

func newTraceExporter(ctx context.Context, endpoint string) (sdktrace.SpanExporter, error) {
	if strings.HasPrefix(endpoint, "http://") {
		return otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/traces"), otlptracehttp.WithInsecure())
	}
	if strings.HasPrefix(endpoint, "https://") {
		return otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/traces"))
	}
	return otlptracehttp.New(ctx, otlptracehttp.WithEndpoint(endpoint), otlptracehttp.WithInsecure())
}

func newMetricExporter(ctx context.Context, endpoint string) (sdkmetric.Exporter, error) {
	if strings.HasPrefix(endpoint, "http://") {
		return otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/metrics"), otlpmetrichttp.WithInsecure())
	}
	if strings.HasPrefix(endpoint, "https://") {
		return otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/metrics"))
	}
	return otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpoint(endpoint), otlpmetrichttp.WithInsecure())
}

func newLogExporter(ctx context.Context, endpoint string) (sdklog.Exporter, error) {
	if strings.HasPrefix(endpoint, "http://") {
		return otlploghttp.New(ctx, otlploghttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/logs"), otlploghttp.WithInsecure())
	}
	if strings.HasPrefix(endpoint, "https://") {
		return otlploghttp.New(ctx, otlploghttp.WithEndpointURL(strings.TrimRight(endpoint, "/")+"/v1/logs"))
	}
	return otlploghttp.New(ctx, otlploghttp.WithEndpoint(endpoint), otlploghttp.WithInsecure())
}

// Shutdown flushes and shuts down all OpenTelemetry providers cleanly.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if r.Metrics != nil {
		r.Metrics.SetAvailable(ctx, r.serviceName, r.environment, false)
	}
	var errs []error
	if r.LoggerProvider != nil {
		errs = append(errs, r.LoggerProvider.Shutdown(ctx))
	}
	if r.MeterProvider != nil {
		errs = append(errs, r.MeterProvider.Shutdown(ctx))
	}
	if r.TracerProvider != nil {
		errs = append(errs, r.TracerProvider.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

// WrapHandler instruments an HTTP handler with OTel spans, RED metrics, and correlated access logs.
func (r *Runtime) WrapHandler(operation string, h http.Handler) http.Handler {
	observed := r.observeHTTP(h)
	return otelhttp.NewHandler(
		observed,
		operation,
		otelhttp.WithTracerProvider(r.TracerProvider),
		otelhttp.WithMeterProvider(r.MeterProvider),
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
			otelhttp.WithMeterProvider(r.MeterProvider),
			otelhttp.WithPropagators(r.Propagator),
		),
	}
}

// RecordOrderOutcome increments the low-cardinality demo.orders.processed_total counter.
func (r *Runtime) RecordOrderOutcome(ctx context.Context, outcome string) {
	if r == nil || r.Metrics == nil {
		return
	}
	r.Metrics.OrdersProcessed.Add(ctx, 1, metric.WithAttributes(
		attribute.String("service.name", r.serviceName),
		attribute.String("deployment.environment", r.environment),
		attribute.String("outcome", outcome),
	))
}
