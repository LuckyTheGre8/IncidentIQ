package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
)

func mapEnv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}

func TestLoadFromEnvDefaults(t *testing.T) {
	cfg, err := config.LoadFromEnv(mapEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("expected default config to succeed, got: %v", err)
	}

	if cfg.Env != config.EnvDevelopment {
		t.Fatalf("expected env=%q, got %q", config.EnvDevelopment, cfg.Env)
	}
	if cfg.APIPort != 8080 {
		t.Fatalf("expected port=8080, got %d", cfg.APIPort)
	}
	if cfg.Addr() != "127.0.0.1:8080" {
		t.Fatalf("expected addr 127.0.0.1:8080, got %q", cfg.Addr())
	}
	if cfg.ReadHeaderTimeout != 5*time.Second || cfg.ShutdownTimeout != 15*time.Second {
		t.Fatalf("unexpected default timeouts: %+v", cfg)
	}
}

func TestProductionValidation(t *testing.T) {
	validProd := map[string]string{
		"INCIDENTIQ_ENV":         "production",
		"LOG_LEVEL":              "info",
		"API_HOST":               "0.0.0.0",
		"API_PORT":               "8443",
		"LOCAL_DEV_AUTH_ENABLED": "false",
		"OIDC_ISSUER_URL":        "https://idp.example.com/realms/incidentiq",
		"OIDC_AUDIENCE":          "incidentiq-api",
		"WEBHOOK_SHARED_SECRET":  "super-strong-prod-webhook-secret-99",
		"DATABASE_URL":           "postgres://app:prod-pass@db.internal:5432/incidentiq?sslmode=require",
		"CORS_ALLOWED_ORIGINS":   "https://incidentiq.example.com",
	}

	if _, err := config.LoadFromEnv(mapEnv(validProd)); err != nil {
		t.Fatalf("expected valid production config, got error: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(m map[string]string)
		wantErr string
	}{
		{
			name: "dev auth enabled in production",
			mutate: func(m map[string]string) {
				m["LOCAL_DEV_AUTH_ENABLED"] = "true"
			},
			wantErr: "LOCAL_DEV_AUTH_ENABLED",
		},
		{
			name: "missing oidc issuer in production",
			mutate: func(m map[string]string) {
				delete(m, "OIDC_ISSUER_URL")
			},
			wantErr: "OIDC_ISSUER_URL is required",
		},
		{
			name: "non-https oidc issuer in production",
			mutate: func(m map[string]string) {
				m["OIDC_ISSUER_URL"] = "http://idp.example.com"
			},
			wantErr: "must use https in production",
		},
		{
			name: "missing oidc audience in production",
			mutate: func(m map[string]string) {
				delete(m, "OIDC_AUDIENCE")
			},
			wantErr: "OIDC_AUDIENCE is required",
		},
		{
			name: "missing webhook secret in production",
			mutate: func(m map[string]string) {
				delete(m, "WEBHOOK_SHARED_SECRET")
			},
			wantErr: "WEBHOOK_SHARED_SECRET is required",
		},
		{
			name: "placeholder webhook secret in production",
			mutate: func(m map[string]string) {
				m["WEBHOOK_SHARED_SECRET"] = "local-dev-webhook-secret-change-me"
			},
			wantErr: "placeholder",
		},
		{
			name: "short webhook secret in production",
			mutate: func(m map[string]string) {
				m["WEBHOOK_SHARED_SECRET"] = "too-short"
			},
			wantErr: "at least 16 characters",
		},
		{
			name: "missing database url in production",
			mutate: func(m map[string]string) {
				delete(m, "DATABASE_URL")
			},
			wantErr: "DATABASE_URL is required",
		},
		{
			name: "dev password in database url in production",
			mutate: func(m map[string]string) {
				m["DATABASE_URL"] = "postgres://app:incidentiq_local_dev_password_change_me@db:5432/incidentiq?sslmode=require"
			},
			wantErr: "local development password",
		},
		{
			name: "disabled sslmode in production",
			mutate: func(m map[string]string) {
				m["DATABASE_URL"] = "postgres://app:prod-pass@db:5432/incidentiq?sslmode=disable"
			},
			wantErr: "sslmode=disable",
		},
		{
			name: "wildcard cors in production",
			mutate: func(m map[string]string) {
				m["CORS_ALLOWED_ORIGINS"] = "*"
			},
			wantErr: "wildcard",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := make(map[string]string, len(validProd))
			for k, v := range validProd {
				env[k] = v
			}
			tc.mutate(env)

			_, err := config.LoadFromEnv(mapEnv(env))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestInvalidFieldBounds(t *testing.T) {
	badConfigs := []struct {
		name string
		env  map[string]string
	}{
		{"invalid env", map[string]string{"INCIDENTIQ_ENV": "staging"}},
		{"invalid log level", map[string]string{"LOG_LEVEL": "trace"}},
		{"port too high", map[string]string{"API_PORT": "70000"}},
		{"port non-numeric", map[string]string{"API_PORT": "abc"}},
		{"read header exceeds read timeout", map[string]string{"API_READ_HEADER_TIMEOUT": "20s", "API_READ_TIMEOUT": "10s"}},
		{"negative shutdown timeout", map[string]string{"API_SHUTDOWN_TIMEOUT": "-1s"}},
		{"body bytes too small", map[string]string{"API_MAX_BODY_BYTES": "10"}},
		{"invalid cors origin", map[string]string{"CORS_ALLOWED_ORIGINS": "ftp://example.com"}},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.LoadFromEnv(mapEnv(tc.env)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	rawWebhook := "my-very-secret-webhook-value-1234"
	rawDBPass := "super-secret-db-password"

	cfg, err := config.LoadFromEnv(mapEnv(map[string]string{
		"WEBHOOK_SHARED_SECRET": rawWebhook,
		"DATABASE_URL":          "postgres://user:" + rawDBPass + "@localhost:5432/incidentiq?sslmode=disable",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	formatted := fmt.Sprintf("%v %#v", cfg.WebhookSharedSecret, cfg.DatabaseURL)
	if strings.Contains(formatted, rawWebhook) || strings.Contains(formatted, rawDBPass) {
		t.Fatalf("secret leaked in formatted output: %s", formatted)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("loaded config", slog.Any("config", cfg))

	logged := buf.String()
	if strings.Contains(logged, rawWebhook) || strings.Contains(logged, rawDBPass) {
		t.Fatalf("secret leaked in slog output: %s", logged)
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in slog output: %s", logged)
	}
}
