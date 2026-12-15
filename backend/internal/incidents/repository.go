package incidents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	ID             uuid.UUID  `json:"id"`
	OrganizationID uuid.UUID  `json:"organization_id"`
	ServiceID      *uuid.UUID `json:"service_id,omitempty"`
	IncidentNumber int64      `json:"incident_number"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	Status         string     `json:"status"`
	Severity       string     `json:"severity"`
	AssigneeUserID *uuid.UUID `json:"assignee_user_id,omitempty"`
	OpenedAt       time.Time  `json:"opened_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// CreateIncidentParams defines inputs for opening a new incident.
type CreateIncidentParams struct {
	ServiceID   *uuid.UUID
	Title       string
	Description string
	Severity    string
	OpenedAt    time.Time
}

// TimelineEvent records an activity entry on an incident timeline.
type TimelineEvent struct {
	ID             uuid.UUID      `json:"id"`
	OrganizationID uuid.UUID      `json:"organization_id"`
	IncidentID     uuid.UUID      `json:"incident_id"`
	ActorUserID    *uuid.UUID     `json:"actor_user_id,omitempty"`
	ActorType      string         `json:"actor_type"`
	EventType      string         `json:"event_type"`
	Summary        string         `json:"summary"`
	Metadata       map[string]any `json:"metadata"`
	RequestID      string         `json:"request_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// IncidentAlertRef describes an alert linked to an incident.
type IncidentAlertRef struct {
	AlertEventID    uuid.UUID `json:"alert_event_id"`
	Fingerprint     string    `json:"fingerprint"`
	Status          string    `json:"status"`
	Severity        string    `json:"severity"`
	Title           string    `json:"title"`
	SourceTimestamp time.Time `json:"source_timestamp"`
	LinkedAt        time.Time `json:"linked_at"`
}

// IncidentGroup maps a deterministic grouping key to its target incident.
type IncidentGroup struct {
	ID              uuid.UUID  `json:"id"`
	OrganizationID  uuid.UUID  `json:"organization_id"`
	GroupKey        string     `json:"group_key"`
	GroupingRule    string     `json:"grouping_rule"`
	IncidentID      uuid.UUID  `json:"incident_id"`
	ServiceID       *uuid.UUID `json:"service_id,omitempty"`
	WindowExpiresAt time.Time  `json:"window_expires_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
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

	openedAt := params.OpenedAt.UTC()
	if openedAt.IsZero() {
		openedAt = time.Now().UTC()
	}

	id := uuid.New()
	row := tx.QueryRow(ctx, `
		INSERT INTO incidents (id, organization_id, service_id, incident_number, title, description, severity, opened_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
		          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
	`, id, orgID, params.ServiceID, nextNum, params.Title, params.Description, params.Severity, openedAt)
	inc, err := scanIncidentRow(row)
	if err != nil {
		return Incident{}, database.MapPgError("create incident", err)
	}
	return inc, nil
}

// GetIncidentByID fetches an incident strictly scoped to orgID.
func (r *Repository) GetIncidentByID(ctx context.Context, orgID, incidentID uuid.UUID) (Incident, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1 AND id = $2
	`, orgID, incidentID)
	inc, err := scanIncidentRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Incident{}, database.ErrNotFound
		}
		return Incident{}, fmt.Errorf("get incident: %w", err)
	}
	return inc, nil
}

// GetIncidentForUpdateTx locks and loads an incident row strictly scoped to orgID inside tx.
func (r *Repository) GetIncidentForUpdateTx(ctx context.Context, tx pgx.Tx, orgID, incidentID uuid.UUID) (Incident, error) {
	row := tx.QueryRow(ctx, `
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1 AND id = $2
		FOR UPDATE
	`, orgID, incidentID)
	inc, err := scanIncidentRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Incident{}, database.ErrNotFound
		}
		return Incident{}, fmt.Errorf("lock incident: %w", err)
	}
	return inc, nil
}

func scanIncidentRow(row pgx.Row) (Incident, error) {
	var inc Incident
	err := row.Scan(
		&inc.ID, &inc.OrganizationID, &inc.ServiceID, &inc.IncidentNumber, &inc.Title, &inc.Description,
		&inc.Status, &inc.Severity, &inc.AssigneeUserID, &inc.OpenedAt, &inc.AcknowledgedAt,
		&inc.ResolvedAt, &inc.ClosedAt, &inc.CreatedAt, &inc.UpdatedAt,
	)
	return inc, err
}

// IncidentFilter scopes ListIncidentsFiltered queries using index-aligned predicates.
type IncidentFilter struct {
	Status    string
	Severity  string
	ServiceID *uuid.UUID
	Limit     int
	Offset    int
}

// ListIncidents lists incidents scoped strictly to orgID with bounded pagination.
func (r *Repository) ListIncidents(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]Incident, error) {
	return r.ListIncidentsFiltered(ctx, orgID, IncidentFilter{Limit: limit, Offset: offset})
}

// ListIncidentsFiltered queries incidents scoped strictly to orgID with optional indexed filters.
func (r *Repository) ListIncidentsFiltered(ctx context.Context, orgID uuid.UUID, filter IncidentFilter) ([]Incident, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	args := []any{orgID}
	var q strings.Builder
	q.WriteString(`
		SELECT id, organization_id, service_id, incident_number, title, description, status, severity,
		       assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		FROM incidents
		WHERE organization_id = $1`)

	if s := strings.ToLower(strings.TrimSpace(filter.Status)); s != "" {
		args = append(args, s)
		fmt.Fprintf(&q, "\n\t\t  AND status = $%d", len(args))
	}
	if sv := strings.ToLower(strings.TrimSpace(filter.Severity)); sv != "" {
		args = append(args, sv)
		fmt.Fprintf(&q, "\n\t\t  AND severity = $%d", len(args))
	}
	if filter.ServiceID != nil {
		args = append(args, *filter.ServiceID)
		fmt.Fprintf(&q, "\n\t\t  AND service_id = $%d", len(args))
	}
	args = append(args, limit, offset)
	fmt.Fprintf(&q, "\n\t\tORDER BY opened_at DESC\n\t\tLIMIT $%d OFFSET $%d", len(args)-1, len(args))

	rows, err := r.pool.Query(ctx, q.String(), args...)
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
	_, err := r.LinkAlertIdempotentTx(ctx, tx, orgID, incidentID, alertEventID)
	return err
}

// LinkAlertIdempotentTx associates an alert event with an incident inside the same organization
// and reports whether a new association row was created.
func (r *Repository) LinkAlertIdempotentTx(ctx context.Context, tx pgx.Tx, orgID, incidentID, alertEventID uuid.UUID) (bool, error) {
	tag, err := tx.Exec(ctx, `
		INSERT INTO incident_alerts (organization_id, incident_id, alert_event_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (organization_id, incident_id, alert_event_id) DO NOTHING
	`, orgID, incidentID, alertEventID)
	if err != nil {
		return false, database.MapPgError("link incident alert", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ListIncidentAlerts lists alert events associated with incidentID strictly within orgID.
func (r *Repository) ListIncidentAlerts(ctx context.Context, orgID, incidentID uuid.UUID, limit int) ([]IncidentAlertRef, error) {
	if limit <= 0 || limit > maxListLimit {
		limit = defaultListLimit
	}
	rows, err := r.pool.Query(ctx, `
		SELECT ia.alert_event_id, ae.fingerprint, ae.status, ae.severity, ae.title, ae.source_timestamp, ia.linked_at
		FROM incident_alerts ia
		JOIN alert_events ae ON ae.organization_id = ia.organization_id AND ae.id = ia.alert_event_id
		WHERE ia.organization_id = $1 AND ia.incident_id = $2
		ORDER BY ae.source_timestamp DESC, ia.linked_at DESC
		LIMIT $3
	`, orgID, incidentID, limit)
	if err != nil {
		return nil, fmt.Errorf("list incident alerts: %w", err)
	}
	defer rows.Close()

	var out []IncidentAlertRef
	for rows.Next() {
		var item IncidentAlertRef
		if err := rows.Scan(
			&item.AlertEventID, &item.Fingerprint, &item.Status, &item.Severity,
			&item.Title, &item.SourceTimestamp, &item.LinkedAt,
		); err != nil {
			return nil, fmt.Errorf("scan incident alert: %w", err)
		}
		out = append(out, item)
	}
	return out, rows.Err()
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
