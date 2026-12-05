package incidents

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

// Incident represents a tracked service incident within an organization.
type Incident struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	ServiceID      *uuid.UUID
	IncidentNumber int64
	Title          string
	Description    string
	Status         string
	Severity       string
	AssigneeUserID *uuid.UUID
	OpenedAt       time.Time
	AcknowledgedAt *time.Time
	ResolvedAt     *time.Time
	ClosedAt       *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// CreateIncidentParams defines inputs for opening a new incident.
type CreateIncidentParams struct {
	ServiceID   *uuid.UUID
	Title       string
	Description string
	Severity    string
}

// TimelineEvent records an activity entry on an incident timeline.
type TimelineEvent struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	IncidentID     uuid.UUID
	ActorUserID    *uuid.UUID
	ActorType      string
	EventType      string
	Summary        string
	Metadata       map[string]any
	RequestID      string
	CreatedAt      time.Time
}

// Repository manages tenant-scoped incidents, alert links, and timelines.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates an incidents Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// CreateIncident creates a new open incident within orgID inside tx, allocating
// a monotonic per-organization incident_number safely under concurrency.
func (r *Repository) CreateIncidentTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, params CreateIncidentParams) (Incident, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, orgID.String()); err != nil {
		return Incident{}, fmt.Errorf("acquire org incident number lock: %w", err)
	}

	var nextNum int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(incident_number), 0) + 1
		FROM incidents
		WHERE organization_id = $1
	`, orgID).Scan(&nextNum); err != nil {
		return Incident{}, fmt.Errorf("allocate incident number: %w", err)
	}

	id := uuid.New()
	var inc Incident
	err := tx.QueryRow(ctx, `
		INSERT INTO incidents (id, organization_id, service_id, incident_number, title, description, severity)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
		          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
	`, id, orgID, params.ServiceID, nextNum, params.Title, params.Description, params.Severity).Scan(
		&inc.ID, &inc.OrganizationID, &inc.ServiceID, &inc.IncidentNumber, &inc.Title, &inc.Description,
		&inc.Status, &inc.Severity, &inc.AssigneeUserID, &inc.OpenedAt, &inc.AcknowledgedAt,
		&inc.ResolvedAt, &inc.ClosedAt, &inc.CreatedAt, &inc.UpdatedAt,
	)
	if err != nil {
		return Incident{}, database.MapPgError("create incident", err)
	}
	return inc, nil
}

// GetIncidentByID fetches an incident strictly scoped to orgID.
func (r *Repository) GetIncidentByID(ctx context.Context, orgID, incidentID uuid.UUID) (Incident, error) {
	var inc Incident
	err := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1 AND id = $2
	`, orgID, incidentID).Scan(
		&inc.ID, &inc.OrganizationID, &inc.ServiceID, &inc.IncidentNumber, &inc.Title, &inc.Description,
		&inc.Status, &inc.Severity, &inc.AssigneeUserID, &inc.OpenedAt, &inc.AcknowledgedAt,
		&inc.ResolvedAt, &inc.ClosedAt, &inc.CreatedAt, &inc.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Incident{}, database.ErrNotFound
		}
		return Incident{}, fmt.Errorf("get incident: %w", err)
	}
	return inc, nil
}

// ListIncidents lists incidents scoped strictly to orgID with bounded pagination.
func (r *Repository) ListIncidents(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]Incident, error) {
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
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1
		ORDER BY opened_at DESC
		LIMIT $2 OFFSET $3
	`, orgID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	defer rows.Close()

	var out []Incident
	for rows.Next() {
		var inc Incident
		if err := rows.Scan(
			&inc.ID, &inc.OrganizationID, &inc.ServiceID, &inc.IncidentNumber, &inc.Title, &inc.Description,
			&inc.Status, &inc.Severity, &inc.AssigneeUserID, &inc.OpenedAt, &inc.AcknowledgedAt,
			&inc.ResolvedAt, &inc.ClosedAt, &inc.CreatedAt, &inc.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan incident: %w", err)
		}
		out = append(out, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate incidents: %w", err)
	}
	return out, nil
}

// LinkAlertTx associates an alert event with an incident inside the same organization.
func (r *Repository) LinkAlertTx(ctx context.Context, tx pgx.Tx, orgID, incidentID, alertEventID uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO incident_alerts (organization_id, incident_id, alert_event_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (organization_id, incident_id, alert_event_id) DO NOTHING
	`, orgID, incidentID, alertEventID)
	if err != nil {
		return database.MapPgError("link incident alert", err)
	}
	return nil
}

// AppendTimelineEventTx appends a timeline record to an incident within orgID.
func (r *Repository) AppendTimelineEventTx(ctx context.Context, tx pgx.Tx, orgID, incidentID uuid.UUID, actorUserID *uuid.UUID, actorType, eventType, summary, requestID string, metadata map[string]any) (TimelineEvent, error) {
	if metadata == nil {
		metadata = map[string]any{}
	}
	metaJSON, err := json.Marshal(metadata)
	if err != nil {
		return TimelineEvent{}, fmt.Errorf("marshal timeline metadata: %w", err)
	}

	id := uuid.New()
	var ev TimelineEvent
	var rawMeta []byte
	err = tx.QueryRow(ctx, `
		INSERT INTO incident_timeline_events (
			id, organization_id, incident_id, actor_user_id, actor_type, event_type, summary, metadata, request_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, organization_id, incident_id, actor_user_id, actor_type, event_type, summary, metadata, request_id, created_at
	`, id, orgID, incidentID, actorUserID, actorType, eventType, summary, metaJSON, requestID).Scan(
		&ev.ID, &ev.OrganizationID, &ev.IncidentID, &ev.ActorUserID, &ev.ActorType,
		&ev.EventType, &ev.Summary, &rawMeta, &ev.RequestID, &ev.CreatedAt,
	)
	if err != nil {
		return TimelineEvent{}, database.MapPgError("append timeline event", err)
	}
	if err := json.Unmarshal(rawMeta, &ev.Metadata); err != nil {
		return TimelineEvent{}, fmt.Errorf("unmarshal timeline metadata: %w", err)
	}
	return ev, nil
}

// ListTimelineEvents lists timeline entries strictly within orgID and incidentID.
func (r *Repository) ListTimelineEvents(ctx context.Context, orgID, incidentID uuid.UUID) ([]TimelineEvent, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, actor_user_id, actor_type, event_type, summary, metadata, request_id, created_at
		FROM incident_timeline_events
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY created_at ASC
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list timeline events: %w", err)
	}
	defer rows.Close()

	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var rawMeta []byte
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.IncidentID, &ev.ActorUserID, &ev.ActorType,
			&ev.EventType, &ev.Summary, &rawMeta, &ev.RequestID, &ev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan timeline event: %w", err)
		}
		if err := json.Unmarshal(rawMeta, &ev.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal timeline metadata: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate timeline events: %w", err)
	}
	return out, nil
}
