package logging_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func TestLoggerJSONFormatAndRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := logging.New("info", "test", &buf)

	logger.Debug("should be filtered out")
	logger.Info("test event",
		slog.String("request_id", "req-123"),
		slog.String("password", "raw-password"),
		slog.String("webhook_secret", "raw-secret"),
		slog.String("authorization", "Bearer raw-jwt"),
		slog.String("database_url", "postgres://u:p@host/db"),
	)

	output := buf.String()
	if strings.Contains(output, "should be filtered out") {
		t.Fatalf("debug message should not appear at info level")
	}
	for _, secret := range []string{"raw-password", "raw-secret", "raw-jwt", "postgres://u:p@host/db"} {
		if strings.Contains(output, secret) {
			t.Fatalf("sensitive value %q leaked in log output: %s", secret, output)
		}
	}

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("expected valid JSON log line, got error %v: %s", err, output)
	}
	if entry["service"] != "incidentiq-api" || entry["env"] != "test" {
		t.Fatalf("unexpected service/env fields: %v", entry)
	}
	if entry["password"] != "[REDACTED]" || entry["webhook_secret"] != "[REDACTED]" {
		t.Fatalf("expected redacted fields, got: %v", entry)
	}
	ts, ok := entry["time"].(string)
	if !ok {
		t.Fatalf("expected string timestamp, got %T", entry["time"])
	}
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		t.Fatalf("timestamp %q is not valid RFC3339Nano: %v", ts, err)
	}
}

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()
	if got := logging.RequestIDFromContext(ctx); got != "" {
		t.Fatalf("expected empty request ID, got %q", got)
	}

	ctx = logging.WithRequestID(ctx, "req-abc")
	if got := logging.RequestIDFromContext(ctx); got != "req-abc" {
		t.Fatalf("expected req-abc, got %q", got)
	}

	var buf bytes.Buffer
	custom := logging.New("debug", "test", &buf)
	ctx = logging.WithLogger(ctx, custom)
	if got := logging.FromContext(ctx, nil); got != custom {
		t.Fatalf("expected custom logger from context")
	}
}
