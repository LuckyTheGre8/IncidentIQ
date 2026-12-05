package audit

import (
	"context"
	"encoding/json"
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

// Event represents an append-only security or lifecycle audit log entry.
type Event struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	ActorUserID    *uuid.UUID
	ActorType      string
	Action         string
	ResourceType   string
	ResourceID     string
	Outcome        string
	RequestID      string
	Metadata       map[string]any
	CreatedAt      time.Time
}

// AppendParams defines inputs for recording an append-only audit event.
type AppendParams struct {
	OrganizationID uuid.UUID
	ActorUserID    *uuid.UUID
	ActorType      string
	Action         string
	ResourceType   string
	ResourceID     string
	Outcome        string
	RequestID      string
	Metadata       map[string]any
}

// Repository manages append-only tenant-scoped audit events.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates an audit Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// Append records an audit event using the connection pool.
func (r *Repository) Append(ctx context.Context, params AppendParams) (Event, error) {
	return appendAuditEvent(ctx, r.pool, params)
}

// AppendTx records an audit event atomically inside an existing transaction.
func (r *Repository) AppendTx(ctx context.Context, tx pgx.Tx, params AppendParams) (Event, error) {
	return appendAuditEvent(ctx, tx, params)
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func appendAuditEvent(ctx context.Context, q queryRower, params AppendParams) (Event, error) {
	metadata := params.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	metaJSON, err := json.Marshal(metadata)
	if err != nil {
		return Event{}, fmt.Errorf("marshal audit metadata: %w", err)
	}

	id := uuid.New()
	var ev Event
	var rawMeta []byte
	err = q.QueryRow(ctx, `
		INSERT INTO audit_events (
			id, organization_id, actor_user_id, actor_type, action, resource_type, resource_id, outcome, request_id, metadata
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id, organization_id, actor_user_id, actor_type, action, resource_type, resource_id, outcome, request_id, metadata, created_at
	`, id, params.OrganizationID, params.ActorUserID, params.ActorType, params.Action,
		params.ResourceType, params.ResourceID, params.Outcome, params.RequestID, metaJSON).Scan(
		&ev.ID, &ev.OrganizationID, &ev.ActorUserID, &ev.ActorType, &ev.Action,
		&ev.ResourceType, &ev.ResourceID, &ev.Outcome, &ev.RequestID, &rawMeta, &ev.CreatedAt,
	)
	if err != nil {
		return Event{}, database.MapPgError("append audit event", err)
	}
	if err := json.Unmarshal(rawMeta, &ev.Metadata); err != nil {
		return Event{}, fmt.Errorf("unmarshal audit metadata: %w", err)
	}
	return ev, nil
}

// ListByOrganization returns audit events strictly scoped to orgID.
func (r *Repository) ListByOrganization(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]Event, error) {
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
		SELECT id, organization_id, actor_user_id, actor_type, action, resource_type, resource_id, outcome, request_id, metadata, created_at
		FROM audit_events
		WHERE organization_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`, orgID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var ev Event
		var rawMeta []byte
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.ActorUserID, &ev.ActorType, &ev.Action,
			&ev.ResourceType, &ev.ResourceID, &ev.Outcome, &ev.RequestID, &rawMeta, &ev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		if err := json.Unmarshal(rawMeta, &ev.Metadata); err != nil {
			return nil, fmt.Errorf("unmarshal audit metadata: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return out, nil
}
