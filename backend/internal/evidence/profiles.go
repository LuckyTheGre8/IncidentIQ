package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrInvalidProfile indicates an invalid telemetry connection profile configuration.
	ErrInvalidProfile = errors.New("invalid telemetry connection profile")
	// ErrSecretSealerMissing indicates profile credentials were provided without an encryption box configured.
	ErrSecretSealerMissing = errors.New("credential encryption key is not configured")
)

// SecretSealer encrypts and decrypts profile credential secrets at rest.
type SecretSealer interface {
	Encrypt(plaintext string) (string, error)
	Decrypt(ciphertext string) (string, error)
}

// ConnectionProfile defines a tenant-scoped telemetry backend endpoint and query policy.
// SecretCiphertext is never serialized to API responses.
type ConnectionProfile struct {
	ID               uuid.UUID         `json:"id"`
	OrganizationID   uuid.UUID         `json:"organization_id"`
	Name             string            `json:"name"`
	BackendType      string            `json:"backend_type"`
	BaseURL          string            `json:"base_url"`
	AuthType         string            `json:"auth_type"`
	SecretCiphertext string            `json:"-"`
	SecretMasked     string            `json:"secret_masked,omitempty"`
	CustomHeaders    map[string]string `json:"custom_headers"`
	TimeoutMs        int               `json:"timeout_ms"`
	MaxResults       int               `json:"max_results"`
	Enabled          bool              `json:"enabled"`
	IsDefault        bool              `json:"is_default"`
	CreatedByUserID  *uuid.UUID        `json:"created_by_user_id,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// ResolvedProfile couples a ConnectionProfile with decrypted credential material.
type ResolvedProfile struct {
	Profile         ConnectionProfile
	PlaintextSecret string
}

// CreateProfileParams defines validated inputs for registering a telemetry connection profile.
type CreateProfileParams struct {
	Name          string
	BackendType   string
	BaseURL       string
	AuthType      string
	Secret        string
	CustomHeaders map[string]string
	TimeoutMs     int
	MaxResults    int
	Enabled       *bool
	IsDefault     bool
}

// ValidateBackendURL ensures a configured backend URL uses http/https, has no embedded credentials,
// and blocks cloud instance metadata addresses.
func ValidateBackendURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w: base_url is required", ErrInvalidProfile)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("%w: base_url must be a valid http or https URL", ErrInvalidProfile)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: base_url must not embed username or password", ErrInvalidProfile)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	switch host {
	case "169.254.169.254", "metadata.google.internal", "100.100.100.200":
		return "", fmt.Errorf("%w: metadata endpoints are forbidden", ErrInvalidProfile)
	}
	return trimmed, nil
}

// MaskBackendSecret returns a redacted secret preview safe for API responses and diagnostics.
func MaskBackendSecret(secret string) string {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 4 {
		return "****"
	}
	return "****" + trimmed[len(trimmed)-4:]
}

func isValidBackendType(b string) bool {
	return b == SourcePrometheus || b == SourceLoki || b == SourceTempo
}

func isValidAuthType(a string) bool {
	return a == "none" || a == "bearer" || a == "basic_header"
}

func sanitizeCustomHeaders(in map[string]string) (map[string]string, error) {
	out := make(map[string]string)
	for k, v := range in {
		cleanK := strings.TrimSpace(k)
		if cleanK == "" {
			continue
		}
		lowerK := strings.ToLower(cleanK)
		if lowerK == "authorization" || lowerK == "cookie" || lowerK == "host" ||
			strings.ContainsAny(cleanK, "\r\n:") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("%w: disallowed or malformed header %q", ErrInvalidProfile, cleanK)
		}
		out[cleanK] = strings.TrimSpace(v)
	}
	return out, nil
}

// ProfileRepository manages tenant-scoped telemetry connection profiles in PostgreSQL.
type ProfileRepository struct {
	pool   *pgxpool.Pool
	sealer SecretSealer
}

// NewProfileRepository creates a ProfileRepository backed by pool and optional SecretSealer.
func NewProfileRepository(pool *pgxpool.Pool, sealer SecretSealer) *ProfileRepository {
	return &ProfileRepository{pool: pool, sealer: sealer}
}

// CreateProfile validates, encrypts credentials, and persists a telemetry connection profile.
func (r *ProfileRepository) CreateProfile(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateProfileParams,
) (ConnectionProfile, error) {
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return ConnectionProfile{}, fmt.Errorf("%w: name is required", ErrInvalidProfile)
	}
	backendType := strings.ToLower(strings.TrimSpace(params.BackendType))
	if !isValidBackendType(backendType) {
		return ConnectionProfile{}, fmt.Errorf("%w: backend_type must be prometheus, loki, or tempo", ErrInvalidProfile)
	}
	baseURL, err := ValidateBackendURL(params.BaseURL)
	if err != nil {
		return ConnectionProfile{}, err
	}
	authType := strings.ToLower(strings.TrimSpace(params.AuthType))
	if authType == "" {
		authType = "none"
	}
	if !isValidAuthType(authType) {
		return ConnectionProfile{}, fmt.Errorf("%w: auth_type must be none, bearer, or basic_header", ErrInvalidProfile)
	}

	secret := strings.TrimSpace(params.Secret)
	if authType != "none" && secret == "" {
		return ConnectionProfile{}, fmt.Errorf("%w: secret is required when auth_type is %s", ErrInvalidProfile, authType)
	}

	headers, err := sanitizeCustomHeaders(params.CustomHeaders)
	if err != nil {
		return ConnectionProfile{}, err
	}
	headersJSON, _ := json.Marshal(headers)

	timeoutMs := params.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 500 || timeoutMs > 30000 {
		return ConnectionProfile{}, fmt.Errorf("%w: timeout_ms must be between 500 and 30000", ErrInvalidProfile)
	}
	maxResults := params.MaxResults
	if maxResults <= 0 {
		maxResults = 50
	}
	if maxResults > hardMaxResults {
		return ConnectionProfile{}, fmt.Errorf("%w: max_results cannot exceed %d", ErrInvalidProfile, hardMaxResults)
	}

	var ciphertext string
	if secret != "" {
		if r.sealer == nil {
			return ConnectionProfile{}, ErrSecretSealerMissing
		}
		enc, encErr := r.sealer.Encrypt(secret)
		if encErr != nil {
			return ConnectionProfile{}, encErr
		}
		ciphertext = enc
	}
	masked := MaskBackendSecret(secret)

	enabled := true
	if params.Enabled != nil {
		enabled = *params.Enabled
	}

	var created ConnectionProfile
	txErr := database.WithTx(ctx, r.pool, func(tx pgx.Tx) error {
		if params.IsDefault && enabled {
			if _, err := tx.Exec(ctx, `
				UPDATE telemetry_connection_profiles
				SET is_default = FALSE, updated_at = NOW()
				WHERE organization_id = $1 AND backend_type = $2 AND is_default = TRUE
			`, orgID, backendType); err != nil {
				return err
			}
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO telemetry_connection_profiles (
				organization_id, name, backend_type, base_url, auth_type,
				secret_ciphertext, secret_masked, custom_headers, timeout_ms, max_results,
				enabled, is_default, created_by_user_id
			)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			RETURNING id, organization_id, name, backend_type, base_url, auth_type,
				secret_ciphertext, secret_masked, custom_headers, timeout_ms, max_results,
				enabled, is_default, created_by_user_id, created_at, updated_at
		`, orgID, name, backendType, baseURL, authType,
			ciphertext, masked, headersJSON, timeoutMs, maxResults,
			enabled, params.IsDefault, actorUserID,
		)
		var scanErr error
		created, scanErr = scanProfile(row)
		return scanErr
	})
	if txErr != nil {
		return ConnectionProfile{}, database.MapPgError("create telemetry profile", txErr)
	}
	return created, nil
}

// ListProfiles lists configured telemetry connection profiles for an organization with masked secrets.
func (r *ProfileRepository) ListProfiles(ctx context.Context, orgID uuid.UUID) ([]ConnectionProfile, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, name, backend_type, base_url, auth_type,
			secret_ciphertext, secret_masked, custom_headers, timeout_ms, max_results,
			enabled, is_default, created_by_user_id, created_at, updated_at
		FROM telemetry_connection_profiles
		WHERE organization_id = $1
		ORDER BY backend_type ASC, is_default DESC, name ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list telemetry profiles: %w", err)
	}
	defer rows.Close()

	out := make([]ConnectionProfile, 0)
	for rows.Next() {
		p, scanErr := scanProfile(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ResolveProfile loads one tenant profile by ID along with decrypted secret material.
func (r *ProfileRepository) ResolveProfile(ctx context.Context, orgID, profileID uuid.UUID) (ResolvedProfile, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, name, backend_type, base_url, auth_type,
			secret_ciphertext, secret_masked, custom_headers, timeout_ms, max_results,
			enabled, is_default, created_by_user_id, created_at, updated_at
		FROM telemetry_connection_profiles
		WHERE organization_id = $1 AND id = $2
	`, orgID, profileID)
	p, err := scanProfile(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResolvedProfile{}, database.ErrNotFound
		}
		return ResolvedProfile{}, err
	}
	return r.decryptProfile(p)
}

// ResolveDefaultProfiles loads active default profiles keyed by backend_type for evidence queries.
func (r *ProfileRepository) ResolveDefaultProfiles(ctx context.Context, orgID uuid.UUID) (map[string]ResolvedProfile, error) {
	out := make(map[string]ResolvedProfile)
	if r == nil || r.pool == nil {
		return out, nil
	}
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, name, backend_type, base_url, auth_type,
			secret_ciphertext, secret_masked, custom_headers, timeout_ms, max_results,
			enabled, is_default, created_by_user_id, created_at, updated_at
		FROM telemetry_connection_profiles
		WHERE organization_id = $1 AND enabled = TRUE AND is_default = TRUE
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("resolve default telemetry profiles: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		p, scanErr := scanProfile(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		resolved, decErr := r.decryptProfile(p)
		if decErr != nil {
			return nil, decErr
		}
		out[p.BackendType] = resolved
	}
	return out, rows.Err()
}

func (r *ProfileRepository) decryptProfile(p ConnectionProfile) (ResolvedProfile, error) {
	var plain string
	if p.SecretCiphertext != "" {
		if r.sealer == nil {
			return ResolvedProfile{}, ErrSecretSealerMissing
		}
		dec, err := r.sealer.Decrypt(p.SecretCiphertext)
		if err != nil {
			return ResolvedProfile{}, err
		}
		plain = dec
	}
	return ResolvedProfile{Profile: p, PlaintextSecret: plain}, nil
}

func scanProfile(row pgx.Row) (ConnectionProfile, error) {
	var p ConnectionProfile
	var rawHeaders []byte
	err := row.Scan(
		&p.ID, &p.OrganizationID, &p.Name, &p.BackendType, &p.BaseURL, &p.AuthType,
		&p.SecretCiphertext, &p.SecretMasked, &rawHeaders, &p.TimeoutMs, &p.MaxResults,
		&p.Enabled, &p.IsDefault, &p.CreatedByUserID, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return ConnectionProfile{}, err
	}
	p.CustomHeaders = map[string]string{}
	_ = json.Unmarshal(rawHeaders, &p.CustomHeaders)
	return p, nil
}

type headerAuthTransport struct {
	base     http.RoundTripper
	authType string
	secret   string
	headers  map[string]string
}

func (t *headerAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	for k, v := range t.headers {
		cloned.Header.Set(k, v)
	}
	switch t.authType {
	case "bearer":
		if t.secret != "" {
			cloned.Header.Set("Authorization", "Bearer "+t.secret)
		}
	case "basic_header":
		if t.secret != "" {
			cloned.Header.Set("Authorization", "Basic "+t.secret)
		}
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(cloned)
}

// NewProfileHTTPClient builds a bounded HTTP client configured with profile auth/custom headers.
func NewProfileHTTPClient(resolved ResolvedProfile) *http.Client {
	timeout := time.Duration(resolved.Profile.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultQueryTimeout
	}
	c := newBoundedHTTPClient(timeout)
	c.Transport = &headerAuthTransport{
		base:     http.DefaultTransport,
		authType: resolved.Profile.AuthType,
		secret:   resolved.PlaintextSecret,
		headers:  resolved.Profile.CustomHeaders,
	}
	return c
}
