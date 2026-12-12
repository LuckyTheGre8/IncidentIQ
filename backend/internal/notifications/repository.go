package notifications

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ChannelEmail        = "email"
	ChannelSlackWebhook = "slack_webhook"
	ChannelWebhook      = "webhook"

	DeliveryPending    = "pending"
	DeliverySent       = "sent"
	DeliveryRetrying   = "retrying"
	DeliveryFailed     = "failed"
	DeliveryDeadLetter = "dead_letter"
)

var (
	ErrInvalidChannel = errors.New("invalid notification channel (must be email, slack_webhook, or webhook)")
	ErrInvalidTarget  = errors.New("invalid destination target configuration")
)

// IsValidChannel reports whether ch is a supported notification channel.
func IsValidChannel(ch string) bool {
	return ch == ChannelEmail || ch == ChannelSlackWebhook || ch == ChannelWebhook
}

// Destination represents a tenant-scoped notification channel configuration.
// SecretCiphertext is intentionally excluded from JSON serialization.
type Destination struct {
	ID               uuid.UUID         `json:"id"`
	OrganizationID   uuid.UUID         `json:"organization_id"`
	Name             string            `json:"name"`
	Channel          string            `json:"channel"`
	TargetConfig     map[string]string `json:"target_config"`
	SecretCiphertext string            `json:"-"`
	SecretMasked     string            `json:"secret_masked,omitempty"`
	Enabled          bool              `json:"enabled"`
	CreatedByUserID  *uuid.UUID        `json:"created_by_user_id,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// CreateDestinationParams defines validated inputs for registering a notification destination.
type CreateDestinationParams struct {
	Name         string
	Channel      string
	TargetConfig map[string]string
	Secret       string
	Enabled      *bool
}

// Delivery records one notification delivery attempt state for an incident.
type Delivery struct {
	ID             uuid.UUID  `json:"id"`
	OrganizationID uuid.UUID  `json:"organization_id"`
	IncidentID     uuid.UUID  `json:"incident_id"`
	DestinationID  uuid.UUID  `json:"destination_id"`
	EventType      string     `json:"event_type"`
	DedupKey       string     `json:"dedup_key"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	MaxAttempts    int        `json:"max_attempts"`
	Subject        string     `json:"subject"`
	Body           string     `json:"body"`
	LastError      string     `json:"last_error,omitempty"`
	NextRetryAt    *time.Time `json:"next_retry_at,omitempty"`
	SentAt         *time.Time `json:"sent_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Repository manages tenant-scoped notification destinations, deliveries, policies, and preferences.
type Repository struct {
	pool      *pgxpool.Pool
	secretBox *SecretBox
}

// NewRepository creates a notifications Repository backed by pool and optional SecretBox.
func NewRepository(pool *pgxpool.Pool, secretBox *SecretBox) *Repository {
	return &Repository{pool: pool, secretBox: secretBox}
}

// CreateDestination registers a new email or Slack webhook destination with encrypted/masked secret handling.
func (r *Repository) CreateDestination(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateDestinationParams,
) (Destination, error) {
	name := strings.TrimSpace(params.Name)
	channel := strings.ToLower(strings.TrimSpace(params.Channel))
	if name == "" {
		return Destination{}, fmt.Errorf("%w: destination name is required", ErrInvalidTarget)
	}
	if !IsValidChannel(channel) {
		return Destination{}, ErrInvalidChannel
	}

	targetCfg := make(map[string]string)
	for k, v := range params.TargetConfig {
		targetCfg[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	secret := strings.TrimSpace(params.Secret)

	switch channel {
	case ChannelEmail:
		addr, err := mail.ParseAddress(targetCfg["to"])
		if err != nil || addr.Address == "" {
			return Destination{}, fmt.Errorf("%w: valid target_config.to email address is required", ErrInvalidTarget)
		}
		targetCfg["to"] = addr.Address
	case ChannelSlackWebhook:
		parsed, err := url.Parse(secret)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return Destination{}, fmt.Errorf("%w: valid http/https webhook secret URL is required for slack_webhook", ErrInvalidTarget)
		}
	case ChannelWebhook:
		if _, err := ValidateWebhookTargetURL(targetCfg["url"]); err != nil {
			return Destination{}, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
		}
		if hdr := targetCfg["signature_header"]; hdr != "" && strings.ContainsAny(hdr, "\r\n: ") {
			return Destination{}, fmt.Errorf("%w: invalid signature_header", ErrInvalidTarget)
		}
		if len(secret) < 16 {
			return Destination{}, fmt.Errorf("%w: signing secret must be at least 16 characters for webhook", ErrInvalidTarget)
		}
	}

	var ciphertext string
	if secret != "" {
		if r.secretBox == nil {
			return Destination{}, ErrSecretKeyMissing
		}
		enc, err := r.secretBox.Encrypt(secret)
		if err != nil {
			return Destination{}, err
		}
		ciphertext = enc
	}
	masked := MaskSecret(channel, secret)

	enabled := true
	if params.Enabled != nil {
		enabled = *params.Enabled
	}

	targetJSON, err := json.Marshal(targetCfg)
	if err != nil {
		return Destination{}, fmt.Errorf("marshal target_config: %w", err)
	}

	row := r.pool.QueryRow(ctx, `
		INSERT INTO notification_destinations (
			organization_id, name, channel, target_config,
			secret_ciphertext, secret_masked, enabled, created_by_user_id
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id, organization_id, name, channel, target_config,
			secret_ciphertext, secret_masked, enabled, created_by_user_id, created_at, updated_at
	`, orgID, name, channel, targetJSON, ciphertext, masked, enabled, actorUserID)

	dest, err := scanDestination(row)
	if err != nil {
		return Destination{}, database.MapPgError("create notification destination", err)
	}
	return dest, nil
}

// ListDestinations returns all destinations for an organization without plaintext secrets.
func (r *Repository) ListDestinations(ctx context.Context, orgID uuid.UUID) ([]Destination, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, name, channel, target_config,
			secret_ciphertext, secret_masked, enabled, created_by_user_id, created_at, updated_at
		FROM notification_destinations
		WHERE organization_id = $1
		ORDER BY created_at DESC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list destinations: %w", err)
	}
	defer rows.Close()

	out := make([]Destination, 0)
	for rows.Next() {
		d, err := scanDestination(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDestination returns a tenant-scoped destination by ID.
func (r *Repository) GetDestination(ctx context.Context, orgID, destID uuid.UUID) (Destination, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, name, channel, target_config,
			secret_ciphertext, secret_masked, enabled, created_by_user_id, created_at, updated_at
		FROM notification_destinations
		WHERE organization_id = $1 AND id = $2
	`, orgID, destID)
	d, err := scanDestination(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Destination{}, database.ErrNotFound
		}
		return Destination{}, err
	}
	return d, nil
}

// DecryptSecret returns the plaintext destination secret if configured.
func (r *Repository) DecryptSecret(dest Destination) (string, error) {
	if dest.SecretCiphertext == "" {
		return "", nil
	}
	if r.secretBox == nil {
		return "", ErrSecretKeyMissing
	}
	return r.secretBox.Decrypt(dest.SecretCiphertext)
}

// ListDeliveries returns notification delivery records for an organization (optionally filtered by incident).
func (r *Repository) ListDeliveries(ctx context.Context, orgID uuid.UUID, incidentID *uuid.UUID) ([]Delivery, error) {
	var rows pgx.Rows
	var err error
	if incidentID != nil {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, incident_id, destination_id, event_type, dedup_key,
				status, attempts, max_attempts, subject, body, last_error,
				next_retry_at, sent_at, created_at, updated_at
			FROM notification_deliveries
			WHERE organization_id = $1 AND incident_id = $2
			ORDER BY created_at DESC
			LIMIT 100
		`, orgID, *incidentID)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, incident_id, destination_id, event_type, dedup_key,
				status, attempts, max_attempts, subject, body, last_error,
				next_retry_at, sent_at, created_at, updated_at
			FROM notification_deliveries
			WHERE organization_id = $1
			ORDER BY created_at DESC
			LIMIT 100
		`, orgID)
	}
	if err != nil {
		return nil, fmt.Errorf("list notification deliveries: %w", err)
	}
	defer rows.Close()

	out := make([]Delivery, 0)
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDelivery returns one tenant-scoped delivery record.
func (r *Repository) GetDelivery(ctx context.Context, orgID, deliveryID uuid.UUID) (Delivery, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, incident_id, destination_id, event_type, dedup_key,
			status, attempts, max_attempts, subject, body, last_error,
			next_retry_at, sent_at, created_at, updated_at
		FROM notification_deliveries
		WHERE organization_id = $1 AND id = $2
	`, orgID, deliveryID)
	d, err := scanDelivery(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Delivery{}, database.ErrNotFound
		}
		return Delivery{}, err
	}
	return d, nil
}

func scanDestination(row pgx.Row) (Destination, error) {
	var d Destination
	var cfgRaw []byte
	if err := row.Scan(
		&d.ID, &d.OrganizationID, &d.Name, &d.Channel, &cfgRaw,
		&d.SecretCiphertext, &d.SecretMasked, &d.Enabled, &d.CreatedByUserID,
		&d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return Destination{}, err
	}
	d.TargetConfig = map[string]string{}
	_ = json.Unmarshal(cfgRaw, &d.TargetConfig)
	return d, nil
}

func scanDelivery(row pgx.Row) (Delivery, error) {
	var d Delivery
	if err := row.Scan(
		&d.ID, &d.OrganizationID, &d.IncidentID, &d.DestinationID, &d.EventType, &d.DedupKey,
		&d.Status, &d.Attempts, &d.MaxAttempts, &d.Subject, &d.Body, &d.LastError,
		&d.NextRetryAt, &d.SentAt, &d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return Delivery{}, err
	}
	return d, nil
}
