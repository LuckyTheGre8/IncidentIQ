package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultListLimit = 50
	maxListLimit     = 200
)

// AlertSource describes a configured alert integration for an organization.
type AlertSource struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	Name           string    `json:"name"`
	Kind           string    `json:"kind"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// AlertEvent represents a persisted, deduplicated alert delivery.
type AlertEvent struct {
	ID              uuid.UUID         `json:"id"`
	OrganizationID  uuid.UUID         `json:"organization_id"`
	AlertSourceID   *uuid.UUID        `json:"alert_source_id,omitempty"`
	ServiceID       *uuid.UUID        `json:"service_id,omitempty"`
	Fingerprint     string            `json:"fingerprint"`
	DedupKey        string            `json:"dedup_key"`
	Status          string            `json:"status"`
	Severity        string            `json:"severity"`
	Title           string            `json:"title"`
	Labels          map[string]string `json:"labels"`
	Annotations     map[string]string `json:"annotations"`
	SourceTimestamp time.Time         `json:"source_timestamp"`
	IngestedAt      time.Time         `json:"ingested_at"`
}

// RecordEventParams defines inputs for idempotently recording an alert event.
type RecordEventParams struct {
	AlertSourceID   *uuid.UUID
	ServiceID       *uuid.UUID
	Fingerprint     string
	DedupKey        string
	Status          string
	Severity        string
	Title           string
	Labels          map[string]string
	Annotations     map[string]string
	SourceTimestamp time.Time
}

// Repository manages tenant-scoped alert sources and alert events.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates an alerts Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// CreateSource creates an alert source storing only a secret hash (never plaintext secret).
func (r *Repository) CreateSource(ctx context.Context, orgID uuid.UUID, name, kind, secretHash string) (AlertSource, error) {
	id := uuid.New()
	var src AlertSource
	err := r.pool.QueryRow(ctx, `
		INSERT INTO alert_sources (id, organization_id, name, kind, secret_hash)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, organization_id, name, kind, status, created_at, updated_at
	`, id, orgID, name, kind, secretHash).Scan(
		&src.ID, &src.OrganizationID, &src.Name, &src.Kind, &src.Status, &src.CreatedAt, &src.UpdatedAt,
	)
	if err != nil {
		return AlertSource{}, database.MapPgError("create alert source", err)
	}
	return src, nil
}

// GetActiveSourceByID returns an active alert source and its stored SHA-256 secret hash.
func (r *Repository) GetActiveSourceByID(ctx context.Context, sourceID uuid.UUID) (AlertSource, string, error) {
	var src AlertSource
	var secretHash string
	err := r.pool.QueryRow(ctx, `
		SELECT s.id, s.organization_id, s.name, s.kind, s.status, s.created_at, s.updated_at, s.secret_hash
		FROM alert_sources s
		JOIN organizations o ON o.id = s.organization_id
		WHERE s.id = $1 AND s.status = 'active' AND o.status = 'active'
	`, sourceID).Scan(
		&src.ID, &src.OrganizationID, &src.Name, &src.Kind, &src.Status, &src.CreatedAt, &src.UpdatedAt, &secretHash,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AlertSource{}, "", database.ErrNotFound
		}
		return AlertSource{}, "", fmt.Errorf("get active alert source: %w", err)
	}
	return src, secretHash, nil
}

// RecordEventTx idempotently inserts an alert event within tx.
// Returns created=false with the existing event if (organization_id, dedup_key) already exists.
func (r *Repository) RecordEventTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, params RecordEventParams) (AlertEvent, bool, error) {
	labels := params.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	annotations := params.Annotations
	if annotations == nil {
		annotations = map[string]string{}
	}
	labelsJSON, err := json.Marshal(labels)
	if err != nil {
		return AlertEvent{}, false, fmt.Errorf("marshal alert labels: %w", err)
	}
	annotationsJSON, err := json.Marshal(annotations)
	if err != nil {
		return AlertEvent{}, false, fmt.Errorf("marshal alert annotations: %w", err)
	}

	sourceTS := params.SourceTimestamp.UTC()
	if sourceTS.IsZero() {
		sourceTS = time.Now().UTC()
	}

	id := uuid.New()
	var ev AlertEvent
	var rawLabels, rawAnnotations []byte
	err = tx.QueryRow(ctx, `
		INSERT INTO alert_events (
			id, organization_id, alert_source_id, service_id, fingerprint, dedup_key,
			status, severity, title, labels, annotations, source_timestamp
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (organization_id, dedup_key) DO NOTHING
		RETURNING id, organization_id, alert_source_id, service_id, fingerprint, dedup_key,
		          status, severity, title, labels, annotations, source_timestamp, ingested_at
	`, id, orgID, params.AlertSourceID, params.ServiceID, params.Fingerprint, params.DedupKey,
		params.Status, params.Severity, params.Title, labelsJSON, annotationsJSON, sourceTS).Scan(
		&ev.ID, &ev.OrganizationID, &ev.AlertSourceID, &ev.ServiceID, &ev.Fingerprint, &ev.DedupKey,
		&ev.Status, &ev.Severity, &ev.Title, &rawLabels, &rawAnnotations, &ev.SourceTimestamp, &ev.IngestedAt,
	)
	if err == nil {
		if err := decodeAlertMaps(rawLabels, rawAnnotations, &ev); err != nil {
			return AlertEvent{}, false, err
		}
		return ev, true, nil
	}

	if !errors.Is(err, pgx.ErrNoRows) {
		return AlertEvent{}, false, database.MapPgError("record alert event", err)
	}

	// Conflict occurred on (organization_id, dedup_key); return existing record idempotently.
	existing, getErr := r.getEventByDedupKey(ctx, tx, orgID, params.DedupKey)
	if getErr != nil {
		return AlertEvent{}, false, getErr
	}
	return existing, false, nil
}

func (r *Repository) getEventByDedupKey(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, dedupKey string) (AlertEvent, error) {
	var ev AlertEvent
	var rawLabels, rawAnnotations []byte
	err := tx.QueryRow(ctx, `
		SELECT id, organization_id, alert_source_id, service_id, fingerprint, dedup_key,
		       status, severity, title, labels, annotations, source_timestamp, ingested_at
		FROM alert_events
		WHERE organization_id = $1 AND dedup_key = $2
	`, orgID, dedupKey).Scan(
		&ev.ID, &ev.OrganizationID, &ev.AlertSourceID, &ev.ServiceID, &ev.Fingerprint, &ev.DedupKey,
		&ev.Status, &ev.Severity, &ev.Title, &rawLabels, &rawAnnotations, &ev.SourceTimestamp, &ev.IngestedAt,
	)
	if err != nil {
		return AlertEvent{}, fmt.Errorf("fetch deduplicated alert event: %w", err)
	}
	if err := decodeAlertMaps(rawLabels, rawAnnotations, &ev); err != nil {
		return AlertEvent{}, err
	}
	return ev, nil
}

// GetEventByID fetches an alert event strictly scoped to orgID.
func (r *Repository) GetEventByID(ctx context.Context, orgID, eventID uuid.UUID) (AlertEvent, error) {
	var ev AlertEvent
	var rawLabels, rawAnnotations []byte
	err := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, alert_source_id, service_id, fingerprint, dedup_key,
		       status, severity, title, labels, annotations, source_timestamp, ingested_at
		FROM alert_events
		WHERE organization_id = $1 AND id = $2
	`, orgID, eventID).Scan(
		&ev.ID, &ev.OrganizationID, &ev.AlertSourceID, &ev.ServiceID, &ev.Fingerprint, &ev.DedupKey,
		&ev.Status, &ev.Severity, &ev.Title, &rawLabels, &rawAnnotations, &ev.SourceTimestamp, &ev.IngestedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AlertEvent{}, database.ErrNotFound
		}
		return AlertEvent{}, fmt.Errorf("get alert event: %w", err)
	}
	if err := decodeAlertMaps(rawLabels, rawAnnotations, &ev); err != nil {
		return AlertEvent{}, err
	}
	return ev, nil
}

// ListEventsByOrg lists alert events scoped strictly to orgID with bounded pagination.
func (r *Repository) ListEventsByOrg(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]AlertEvent, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if offset < 0 {
		offset = 0
	}

	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, alert_source_id, service_id, fingerprint, dedup_key,
		       status, severity, title, labels, annotations, source_timestamp, ingested_at
		FROM alert_events
		WHERE organization_id = $1
		ORDER BY ingested_at DESC
		LIMIT $2 OFFSET $3
	`, orgID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list alert events: %w", err)
	}
	defer rows.Close()

	var out []AlertEvent
	for rows.Next() {
		var ev AlertEvent
		var rawLabels, rawAnnotations []byte
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.AlertSourceID, &ev.ServiceID, &ev.Fingerprint, &ev.DedupKey,
			&ev.Status, &ev.Severity, &ev.Title, &rawLabels, &rawAnnotations, &ev.SourceTimestamp, &ev.IngestedAt,
		); err != nil {
			return nil, fmt.Errorf("scan alert event: %w", err)
		}
		if err := decodeAlertMaps(rawLabels, rawAnnotations, &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate alert events: %w", err)
	}
	return out, nil
}

func decodeAlertMaps(rawLabels, rawAnnotations []byte, ev *AlertEvent) error {
	if err := json.Unmarshal(rawLabels, &ev.Labels); err != nil {
		return fmt.Errorf("unmarshal alert labels: %w", err)
	}
	if err := json.Unmarshal(rawAnnotations, &ev.Annotations); err != nil {
		return fmt.Errorf("unmarshal alert annotations: %w", err)
	}
	return nil
}
