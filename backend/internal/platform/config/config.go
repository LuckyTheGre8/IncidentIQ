package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	EnvDevelopment = "development"
	EnvTest        = "test"
	EnvProduction  = "production"

	devWebhookPlaceholder  = "local-dev-webhook-secret-change-me"
	devPasswordPlaceholder = "incidentiq_local_dev_password_change_me"

	minSecretLen = 16
	minBodyBytes = 1024
	maxBodyBytes = 16 * 1024 * 1024 // 16 MiB
)

// Secret wraps a sensitive string so accidental formatting or logging never reveals it.
type Secret string

// String returns a static redaction marker.
func (s Secret) String() string {
	if s == "" {
		return "<empty>"
	}
	return "[REDACTED]"
}

// GoString returns a static redaction marker for %#v formatting.
func (s Secret) GoString() string {
	return s.String()
}

// LogValue ensures log/slog always emits a redacted marker.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// Value returns the raw secret value for intentional boundary consumers.
func (s Secret) Value() string {
	return string(s)
}

// Config holds validated runtime configuration for the IncidentIQ API server.
type Config struct {
	Env                     string
	LogLevel                string
	APIHost                 string
	APIPort                 int
	LocalDevAuthEnabled     bool
	LocalDevAuthSecret      Secret
	OIDCIssuerURL           string
	OIDCAudience            string
	WebhookSharedSecret     Secret
	DatabaseURL             Secret
	ReadHeaderTimeout       time.Duration
	ReadTimeout             time.Duration
	WriteTimeout            time.Duration
	IdleTimeout             time.Duration
	ShutdownTimeout         time.Duration
	MaxBodyBytes            int64
	WebhookMaxBodyBytes     int64
	WebhookReplayWindow     time.Duration
	RateLimitRPS            float64
	RateLimitBurst          int
	WebhookRateLimitRPS     float64
	WebhookRateLimitBurst   int
	IngestionMaxPendingJobs int
	WebhookBatchMaxAlerts   int
	CORSAllowedOrigins      []string
	PrometheusURL           string
	LokiURL                 string
	TempoURL                string
	GrafanaURL              string
	EvidenceQueryTimeout    time.Duration
	EvidenceMaxTimeRange    time.Duration
	EvidenceMaxResults      int
	AIEngineURL             string
	AIRequestTimeout        time.Duration
	NotificationSecretKey   Secret
	SMTPHost                string
	SMTPPort                int
	SMTPUsername            string
	SMTPPassword            Secret
	SMTPFrom                string
}

// Load reads configuration from process environment variables and validates it.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv reads configuration using the supplied lookup function and validates it.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{
		Env:                     defaultString(getenv("INCIDENTIQ_ENV"), EnvDevelopment),
		LogLevel:                strings.ToLower(defaultString(getenv("LOG_LEVEL"), "info")),
		APIHost:                 defaultString(getenv("API_HOST"), "127.0.0.1"),
		APIPort:                 8080,
		LocalDevAuthSecret:      Secret(strings.TrimSpace(getenv("LOCAL_DEV_AUTH_SECRET"))),
		OIDCIssuerURL:           strings.TrimSpace(getenv("OIDC_ISSUER_URL")),
		OIDCAudience:            strings.TrimSpace(getenv("OIDC_AUDIENCE")),
		WebhookSharedSecret:     Secret(strings.TrimSpace(getenv("WEBHOOK_SHARED_SECRET"))),
		DatabaseURL:             Secret(strings.TrimSpace(getenv("DATABASE_URL"))),
		ReadHeaderTimeout:       5 * time.Second,
		ReadTimeout:             15 * time.Second,
		WriteTimeout:            30 * time.Second,
		IdleTimeout:             60 * time.Second,
		ShutdownTimeout:         15 * time.Second,
		MaxBodyBytes:            1 << 20,   // 1 MiB
		WebhookMaxBodyBytes:     512 << 10, // 512 KiB
		WebhookReplayWindow:     5 * time.Minute,
		RateLimitRPS:            20,
		RateLimitBurst:          40,
		WebhookRateLimitRPS:     10,
		WebhookRateLimitBurst:   20,
		IngestionMaxPendingJobs: 5000,
		WebhookBatchMaxAlerts:   100,
		PrometheusURL:           strings.TrimRight(strings.TrimSpace(getenv("PROMETHEUS_URL")), "/"),
		LokiURL:                 strings.TrimRight(strings.TrimSpace(getenv("LOKI_URL")), "/"),
		TempoURL:                strings.TrimRight(strings.TrimSpace(getenv("TEMPO_URL")), "/"),
		GrafanaURL:              strings.TrimRight(strings.TrimSpace(getenv("GRAFANA_URL")), "/"),
		EvidenceQueryTimeout:    5 * time.Second,
		EvidenceMaxTimeRange:    6 * time.Hour,
		EvidenceMaxResults:      50,
		AIEngineURL:             strings.TrimRight(strings.TrimSpace(getenv("AI_ENGINE_URL")), "/"),
		AIRequestTimeout:        30 * time.Second,
		NotificationSecretKey:   Secret(strings.TrimSpace(getenv("NOTIFICATION_SECRET_KEY"))),
		SMTPHost:                strings.TrimSpace(getenv("SMTP_HOST")),
		SMTPPort:                587,
		SMTPUsername:            strings.TrimSpace(getenv("SMTP_USERNAME")),
		SMTPPassword:            Secret(strings.TrimSpace(getenv("SMTP_PASSWORD"))),
		SMTPFrom:                strings.TrimSpace(getenv("SMTP_FROM")),
	}

	var parseErrs []error

	if raw := strings.TrimSpace(getenv("API_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Errorf("invalid API_PORT %q: %w", raw, err))
		} else {
			cfg.APIPort = port
		}
	}

	if raw := strings.TrimSpace(getenv("LOCAL_DEV_AUTH_ENABLED")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Errorf("invalid LOCAL_DEV_AUTH_ENABLED %q: %w", raw, err))
		} else {
			cfg.LocalDevAuthEnabled = enabled
		}
	}

	parseDurationField(getenv, "API_READ_HEADER_TIMEOUT", &cfg.ReadHeaderTimeout, &parseErrs)
	parseDurationField(getenv, "API_READ_TIMEOUT", &cfg.ReadTimeout, &parseErrs)
	parseDurationField(getenv, "API_WRITE_TIMEOUT", &cfg.WriteTimeout, &parseErrs)
	parseDurationField(getenv, "API_IDLE_TIMEOUT", &cfg.IdleTimeout, &parseErrs)
	parseDurationField(getenv, "API_SHUTDOWN_TIMEOUT", &cfg.ShutdownTimeout, &parseErrs)
	parseDurationField(getenv, "WEBHOOK_REPLAY_WINDOW", &cfg.WebhookReplayWindow, &parseErrs)

	if raw := strings.TrimSpace(getenv("API_MAX_BODY_BYTES")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Errorf("invalid API_MAX_BODY_BYTES %q: %w", raw, err))
		} else {
			cfg.MaxBodyBytes = n
		}
	}

	if raw := strings.TrimSpace(getenv("WEBHOOK_MAX_BODY_BYTES")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Errorf("invalid WEBHOOK_MAX_BODY_BYTES %q: %w", raw, err))
		} else {
			cfg.WebhookMaxBodyBytes = n
		}
	}

	parseFloatField(getenv, "RATE_LIMIT_RPS", &cfg.RateLimitRPS, &parseErrs)
	parseIntField(getenv, "RATE_LIMIT_BURST", &cfg.RateLimitBurst, &parseErrs)
	parseFloatField(getenv, "WEBHOOK_RATE_LIMIT_RPS", &cfg.WebhookRateLimitRPS, &parseErrs)
	parseIntField(getenv, "WEBHOOK_RATE_LIMIT_BURST", &cfg.WebhookRateLimitBurst, &parseErrs)
	parseIntField(getenv, "INGESTION_MAX_PENDING_JOBS", &cfg.IngestionMaxPendingJobs, &parseErrs)
	parseIntField(getenv, "WEBHOOK_BATCH_MAX_ALERTS", &cfg.WebhookBatchMaxAlerts, &parseErrs)
	parseDurationField(getenv, "EVIDENCE_QUERY_TIMEOUT", &cfg.EvidenceQueryTimeout, &parseErrs)
	parseDurationField(getenv, "EVIDENCE_MAX_TIME_RANGE", &cfg.EvidenceMaxTimeRange, &parseErrs)
	parseIntField(getenv, "EVIDENCE_MAX_RESULTS", &cfg.EvidenceMaxResults, &parseErrs)
	parseDurationField(getenv, "AI_REQUEST_TIMEOUT", &cfg.AIRequestTimeout, &parseErrs)
	parseIntField(getenv, "SMTP_PORT", &cfg.SMTPPort, &parseErrs)

	if raw := strings.TrimSpace(getenv("CORS_ALLOWED_ORIGINS")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			origin := strings.TrimSpace(part)
			if origin != "" {
				cfg.CORSAllowedOrigins = append(cfg.CORSAllowedOrigins, origin)
			}
		}
	}

	if len(parseErrs) > 0 {
		return Config{}, errors.Join(parseErrs...)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks bounds, formats, and fail-closed production requirements.
func (c Config) Validate() error {
	var errs []error

	switch c.Env {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		errs = append(errs, fmt.Errorf("INCIDENTIQ_ENV must be one of development, test, production; got %q", c.Env))
	}

	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("LOG_LEVEL must be one of debug, info, warn, error; got %q", c.LogLevel))
	}

	if c.APIHost == "" {
		errs = append(errs, errors.New("API_HOST must not be empty"))
	} else if strings.ContainsAny(c.APIHost, " \t\r\n") {
		errs = append(errs, errors.New("API_HOST must not contain whitespace"))
	}

	if c.APIPort < 1 || c.APIPort > 65535 {
		errs = append(errs, fmt.Errorf("API_PORT must be between 1 and 65535; got %d", c.APIPort))
	}

	if c.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("API_READ_HEADER_TIMEOUT must be positive"))
	}
	if c.ReadTimeout <= 0 {
		errs = append(errs, errors.New("API_READ_TIMEOUT must be positive"))
	}
	if c.ReadHeaderTimeout > c.ReadTimeout {
		errs = append(errs, errors.New("API_READ_HEADER_TIMEOUT must not exceed API_READ_TIMEOUT"))
	}
	if c.WriteTimeout <= 0 {
		errs = append(errs, errors.New("API_WRITE_TIMEOUT must be positive"))
	}
	if c.IdleTimeout <= 0 {
		errs = append(errs, errors.New("API_IDLE_TIMEOUT must be positive"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("API_SHUTDOWN_TIMEOUT must be positive"))
	}
	if c.MaxBodyBytes < minBodyBytes || c.MaxBodyBytes > maxBodyBytes {
		errs = append(errs, fmt.Errorf("API_MAX_BODY_BYTES must be between %d and %d; got %d", minBodyBytes, maxBodyBytes, c.MaxBodyBytes))
	}
	if c.WebhookMaxBodyBytes < minBodyBytes || c.WebhookMaxBodyBytes > maxBodyBytes {
		errs = append(errs, fmt.Errorf("WEBHOOK_MAX_BODY_BYTES must be between %d and %d; got %d", minBodyBytes, maxBodyBytes, c.WebhookMaxBodyBytes))
	}
	if c.WebhookReplayWindow <= 0 {
		errs = append(errs, errors.New("WEBHOOK_REPLAY_WINDOW must be positive"))
	}
	if c.RateLimitRPS <= 0 {
		errs = append(errs, errors.New("RATE_LIMIT_RPS must be positive"))
	}
	if c.RateLimitBurst < 1 {
		errs = append(errs, errors.New("RATE_LIMIT_BURST must be at least 1"))
	}
	if c.WebhookRateLimitRPS <= 0 {
		errs = append(errs, errors.New("WEBHOOK_RATE_LIMIT_RPS must be positive"))
	}
	if c.WebhookRateLimitBurst < 1 {
		errs = append(errs, errors.New("WEBHOOK_RATE_LIMIT_BURST must be at least 1"))
	}
	if c.IngestionMaxPendingJobs < 1 || c.IngestionMaxPendingJobs > 500000 {
		errs = append(errs, errors.New("INGESTION_MAX_PENDING_JOBS must be between 1 and 500000"))
	}
	if c.WebhookBatchMaxAlerts < 1 || c.WebhookBatchMaxAlerts > 100 {
		errs = append(errs, errors.New("WEBHOOK_BATCH_MAX_ALERTS must be between 1 and 100"))
	}

	for _, origin := range c.CORSAllowedOrigins {
		if origin == "*" {
			if c.Env == EnvProduction {
				errs = append(errs, errors.New("CORS_ALLOWED_ORIGINS must not allow wildcard '*' in production"))
			}
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("invalid CORS origin %q", origin))
		}
	}

	if c.DatabaseURL != "" {
		if err := validateDatabaseURL(c.DatabaseURL.Value(), c.Env == EnvProduction); err != nil {
			errs = append(errs, err)
		}
	}

	if c.OIDCIssuerURL != "" {
		if err := validateOIDCIssuerURL(c.OIDCIssuerURL, c.Env == EnvProduction); err != nil {
			errs = append(errs, err)
		}
	}

	for _, pair := range []struct {
		name string
		val  string
	}{
		{"PROMETHEUS_URL", c.PrometheusURL},
		{"LOKI_URL", c.LokiURL},
		{"TEMPO_URL", c.TempoURL},
		{"GRAFANA_URL", c.GrafanaURL},
		{"AI_ENGINE_URL", c.AIEngineURL},
	} {
		if pair.val != "" {
			if err := validateHTTPURL(pair.name, pair.val); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if c.AIRequestTimeout < time.Second || c.AIRequestTimeout > 120*time.Second {
		errs = append(errs, errors.New("AI_REQUEST_TIMEOUT must be between 1s and 120s"))
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		errs = append(errs, errors.New("SMTP_PORT must be between 1 and 65535"))
	}
	if c.EvidenceQueryTimeout < 100*time.Millisecond || c.EvidenceQueryTimeout > 30*time.Second {
		errs = append(errs, errors.New("EVIDENCE_QUERY_TIMEOUT must be between 100ms and 30s"))
	}
	if c.EvidenceMaxTimeRange < time.Minute || c.EvidenceMaxTimeRange > 24*time.Hour {
		errs = append(errs, errors.New("EVIDENCE_MAX_TIME_RANGE must be between 1m and 24h"))
	}
	if c.EvidenceMaxResults < 1 || c.EvidenceMaxResults > 200 {
		errs = append(errs, errors.New("EVIDENCE_MAX_RESULTS must be between 1 and 200"))
	}

	if c.LocalDevAuthEnabled && c.Env != EnvProduction {
		if len(c.LocalDevAuthSecret.Value()) < minSecretLen {
			errs = append(errs, fmt.Errorf("LOCAL_DEV_AUTH_SECRET must be at least %d characters when LOCAL_DEV_AUTH_ENABLED=true", minSecretLen))
		}
	}

	if c.Env == EnvProduction {
		if c.LocalDevAuthEnabled {
			errs = append(errs, errors.New("LOCAL_DEV_AUTH_ENABLED must be false in production"))
		}
		if c.OIDCIssuerURL == "" {
			errs = append(errs, errors.New("OIDC_ISSUER_URL is required in production"))
		}
		if c.OIDCAudience == "" {
			errs = append(errs, errors.New("OIDC_AUDIENCE is required in production"))
		}
		secret := c.WebhookSharedSecret.Value()
		if secret == "" {
			errs = append(errs, errors.New("WEBHOOK_SHARED_SECRET is required in production"))
		} else if secret == devWebhookPlaceholder {
			errs = append(errs, errors.New("WEBHOOK_SHARED_SECRET must not use the local development placeholder in production"))
		} else if len(secret) < minSecretLen {
			errs = append(errs, fmt.Errorf("WEBHOOK_SHARED_SECRET must be at least %d characters in production", minSecretLen))
		}
		if c.DatabaseURL == "" {
			errs = append(errs, errors.New("DATABASE_URL is required in production"))
		}
	}

	return errors.Join(errs...)
}

// Addr returns the host:port listen address.
func (c Config) Addr() string {
	return net.JoinHostPort(c.APIHost, strconv.Itoa(c.APIPort))
}

// LogValue emits a safe, secret-redacted representation for structured logs.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("log_level", c.LogLevel),
		slog.String("addr", c.Addr()),
		slog.Bool("local_dev_auth_enabled", c.LocalDevAuthEnabled),
		slog.Any("local_dev_auth_secret", c.LocalDevAuthSecret),
		slog.String("oidc_issuer_url", c.OIDCIssuerURL),
		slog.String("oidc_audience", c.OIDCAudience),
		slog.Any("webhook_shared_secret", c.WebhookSharedSecret),
		slog.Any("database_url", c.DatabaseURL),
		slog.Duration("read_header_timeout", c.ReadHeaderTimeout),
		slog.Duration("read_timeout", c.ReadTimeout),
		slog.Duration("write_timeout", c.WriteTimeout),
		slog.Duration("idle_timeout", c.IdleTimeout),
		slog.Duration("shutdown_timeout", c.ShutdownTimeout),
		slog.Int64("max_body_bytes", c.MaxBodyBytes),
		slog.Int("cors_allowed_origins_count", len(c.CORSAllowedOrigins)),
	)
}

func validateDatabaseURL(raw string, prod bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid DATABASE_URL: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return fmt.Errorf("DATABASE_URL scheme must be postgres or postgresql; got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("DATABASE_URL must include a host")
	}
	if prod {
		if pw, ok := u.User.Password(); ok && pw == devPasswordPlaceholder {
			return errors.New("DATABASE_URL must not use the local development password in production")
		}
		if strings.EqualFold(u.Query().Get("sslmode"), "disable") {
			return errors.New("DATABASE_URL must not disable TLS (sslmode=disable) in production")
		}
	}
	return nil
}

func validateOIDCIssuerURL(raw string, prod bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid OIDC_ISSUER_URL: %w", err)
	}
	if u.Host == "" {
		return errors.New("OIDC_ISSUER_URL must include a host")
	}
	if prod {
		if u.Scheme != "https" {
			return errors.New("OIDC_ISSUER_URL must use https in production")
		}
	} else if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("OIDC_ISSUER_URL scheme must be http or https; got %q", u.Scheme)
	}
	return nil
}

func validateHTTPURL(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", name, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http or https URL with host", name)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not embed credentials in URL", name)
	}
	return nil
}

func parseDurationField(getenv func(string) string, key string, target *time.Duration, errs *[]error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s %q: %w", key, raw, err))
		return
	}
	*target = d
}

func parseIntField(getenv func(string) string, key string, target *int, errs *[]error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s %q: %w", key, raw, err))
		return
	}
	*target = v
}

func parseFloatField(getenv func(string) string, key string, target *float64, errs *[]error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s %q: %w", key, raw, err))
		return
	}
	*target = v
}

func defaultString(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}
