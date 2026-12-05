package telemetry

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/trace"
)

type traceCorrelatedHandler struct {
	inner        slog.Handler
	otelLogger   otellog.Logger
	service      string
	version      string
	env          string
	deploymentID string
}

func newCorrelatedLogger(w io.Writer, lp *sdklog.LoggerProvider, cfg Config) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	jsonHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
				}
			}
			return a
		},
	})

	var otelLog otellog.Logger
	if lp != nil {
		otelLog = lp.Logger(cfg.ServiceName)
	}

	return slog.New(&traceCorrelatedHandler{
		inner:        jsonHandler,
		otelLogger:   otelLog,
		service:      cfg.ServiceName,
		version:      cfg.ServiceVersion,
		env:          cfg.Environment,
		deploymentID: cfg.DeploymentID,
	})
}

func (h *traceCorrelatedHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *traceCorrelatedHandler) Handle(ctx context.Context, r slog.Record) error {
	rec := r.Clone()
	rec.AddAttrs(
		slog.String("service.name", h.service),
		slog.String("service.version", h.version),
		slog.String("deployment.environment", h.env),
		slog.String("deployment.id", h.deploymentID),
	)

	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() {
		rec.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
			slog.String("trace_flags", sc.TraceFlags().String()),
		)
	}

	if h.otelLogger != nil {
		var otelRec otellog.Record
		otelRec.SetTimestamp(rec.Time.UTC())
		otelRec.SetBody(attribute.StringValue(rec.Message))
		otelRec.SetSeverity(slogToOTelSeverity(rec.Level))
		otelRec.SetSeverityText(rec.Level.String())
		var kv []attribute.KeyValue
		rec.Attrs(func(a slog.Attr) bool {
			kv = append(kv, attribute.String(a.Key, a.Value.String()))
			return true
		})
		otelRec.AddAttributes(kv...)
		h.otelLogger.Emit(ctx, otelRec)
	}

	return h.inner.Handle(ctx, rec)
}

func (h *traceCorrelatedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceCorrelatedHandler{
		inner:        h.inner.WithAttrs(attrs),
		otelLogger:   h.otelLogger,
		service:      h.service,
		version:      h.version,
		env:          h.env,
		deploymentID: h.deploymentID,
	}
}

func (h *traceCorrelatedHandler) WithGroup(name string) slog.Handler {
	return &traceCorrelatedHandler{
		inner:        h.inner.WithGroup(name),
		otelLogger:   h.otelLogger,
		service:      h.service,
		version:      h.version,
		env:          h.env,
		deploymentID: h.deploymentID,
	}
}

func slogToOTelSeverity(l slog.Level) otellog.Severity {
	switch {
	case l >= slog.LevelError:
		return otellog.SeverityError
	case l >= slog.LevelWarn:
		return otellog.SeverityWarn
	case l >= slog.LevelInfo:
		return otellog.SeverityInfo
	default:
		return otellog.SeverityDebug
	}
}
