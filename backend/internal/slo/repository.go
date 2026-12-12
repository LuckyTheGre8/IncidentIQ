package slo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	SLIAvailability     = "availability"
	SLILatencyP99       = "latency_p99"
	SLIIncidentFreeTime = "incident_free_time"
)

var (
	// ErrInvalidDefinition indicates an invalid SLI type, target percentage, or window configuration.
	ErrInvalidDefinition = errors.New("invalid slo definition")
)

// IsValidSLIType reports whether sliType is supported by IncidentIQ.
func IsValidSLIType(sliType string) bool {
	switch strings.ToLower(strings.TrimSpace(sliType)) {
	case SLIAvailability, SLILatencyP99, SLIIncidentFreeTime:
		return true
	default:
		return false
	}
}

// Definition represents a persisted Service Level Objective bound to a tenant service.
type Definition struct {
	ID                 uuid.UUID `json:"id"`
	OrganizationID     uuid.UUID `json:"organization_id"`
	ServiceID          uuid.UUID `json:"service_id"`
	Name               string    `json:"name"`
	Description        string    `json:"description,omitempty"`
	SLIType            string    `json:"sli_type"`
	TargetPercent      float64   `json:"target_percent"`
	WindowDays         int       `json:"window_days"`
	LatencyThresholdMs int       `json:"latency_threshold_ms,omitempty"`
	ExcludedSeverities []string  `json:"excluded_severities"`
	Enabled            bool      `json:"enabled"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// CreateDefinitionParams defines validated inputs for creating an SLO definition.
type CreateDefinitionParams struct {
	ServiceID          uuid.UUID
	Name               string
	Description        string
	SLIType            string
	TargetPercent      float64
	WindowDays         int
	LatencyThresholdMs int
	ExcludedSeverities []string
	Enabled            *bool
}

// Repository manages tenant-scoped SLO definitions.
type Repository struct {
	pool    *pgxpool.Pool
	svcRepo *services.Repository
}

// NewRepository creates an SLO repository backed by pool and service ownership verification.
func NewRepository(pool *pgxpool.Pool, svcRepo *services.Repository) *Repository {
	return &Repository{pool: pool, svcRepo: svcRepo}
}

// CreateDefinition validates and persists an SLO definition for a service within orgID.
func (r *Repository) CreateDefinition(ctx context.Context, orgID uuid.UUID, params CreateDefinitionParams) (Definition, error) {
	name := strings.TrimSpace(params.Name)
	sliType := strings.ToLower(strings.TrimSpace(params.SLIType))
	if name == "" {
		return Definition{}, fmt.Errorf("%w: name is required", ErrInvalidDefinition)
	}
	if !IsValidSLIType(sliType) {
		return Definition{}, fmt.Errorf("%w: unsupported sli_type %q", ErrInvalidDefinition, params.SLIType)
	}
	if params.TargetPercent <= 0 || params.TargetPercent > 100 {
		return Definition{}, fmt.Errorf("%w: target_percent must be in (0, 100]", ErrInvalidDefinition)
	}
	if params.WindowDays < 1 || params.WindowDays > 90 {
		return Definition{}, fmt.Errorf("%w: window_days must be between 1 and 90", ErrInvalidDefinition)
	}
	if sliType == SLILatencyP99 && params.LatencyThresholdMs <= 0 {
		return Definition{}, fmt.Errorf("%w: latency_threshold_ms must be > 0 for latency_p99", ErrInvalidDefinition)
	}
	if r.svcRepo != nil {
		if _, err := r.svcRepo.GetServiceByID(ctx, orgID, params.ServiceID); err != nil {
			return Definition{}, err
		}
	}

	excluded := params.ExcludedSeverities
	if len(excluded) == 0 {
		excluded = []string{incidents.SeverityInformational}
	}
	normalizedExcl := make([]string, 0, len(excluded))
	for _, s := range excluded {
		clean := strings.ToLower(strings.TrimSpace(s))
		if !incidents.IsValidSeverity(clean) {
			return Definition{}, fmt.Errorf("%w: invalid excluded severity %q", ErrInvalidDefinition, s)
		}
		normalizedExcl = append(normalizedExcl, clean)
	}
	exclJSON, err := json.Marshal(normalizedExcl)
	if err != nil {
		return Definition{}, fmt.Errorf("marshal excluded severities: %w", err)
	}

	enabled := true
	if params.Enabled != nil {
		enabled = *params.Enabled
	}

	row := r.pool.QueryRow(ctx, `
		INSERT INTO slo_definitions (
			organization_id, service_id, name, description, sli_type,
			target_percent, window_days, latency_threshold_ms, excluded_severities, enabled
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING id, organization_id, service_id, name, description, sli_type,
			target_percent::double precision, window_days, latency_threshold_ms,
			excluded_severities, enabled, created_at, updated_at
	`, orgID, params.ServiceID, name, strings.TrimSpace(params.Description), sliType,
		params.TargetPercent, params.WindowDays, params.LatencyThresholdMs, exclJSON, enabled)

	def, err := scanDefinition(row)
	if err != nil {
		return Definition{}, database.MapPgError("create slo definition", err)
	}
	return def, nil
}

// ListDefinitions returns all SLO definitions for an organization (optionally filtered by serviceID).
func (r *Repository) ListDefinitions(ctx context.Context, orgID uuid.UUID, serviceID *uuid.UUID) ([]Definition, error) {
	var rows pgx.Rows
	var err error
	if serviceID != nil {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, service_id, name, description, sli_type,
				target_percent::double precision, window_days, latency_threshold_ms,
				excluded_severities, enabled, created_at, updated_at
			FROM slo_definitions
			WHERE organization_id = $1 AND service_id = $2
			ORDER BY created_at DESC
		`, orgID, *serviceID)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, service_id, name, description, sli_type,
				target_percent::double precision, window_days, latency_threshold_ms,
				excluded_severities, enabled, created_at, updated_at
			FROM slo_definitions
			WHERE organization_id = $1
			ORDER BY created_at DESC
		`, orgID)
	}
	if err != nil {
		return nil, fmt.Errorf("list slo definitions: %w", err)
	}
	defer rows.Close()

	out := make([]Definition, 0)
	for rows.Next() {
		d, err := scanDefinition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDefinition returns one tenant-scoped SLO definition by ID.
func (r *Repository) GetDefinition(ctx context.Context, orgID, sloID uuid.UUID) (Definition, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, service_id, name, description, sli_type,
			target_percent::double precision, window_days, latency_threshold_ms,
			excluded_severities, enabled, created_at, updated_at
		FROM slo_definitions
		WHERE organization_id = $1 AND id = $2
	`, orgID, sloID)
	d, err := scanDefinition(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Definition{}, database.ErrNotFound
		}
		return Definition{}, err
	}
	return d, nil
}

func scanDefinition(row pgx.Row) (Definition, error) {
	var d Definition
	var exclRaw []byte
	if err := row.Scan(
		&d.ID, &d.OrganizationID, &d.ServiceID, &d.Name, &d.Description, &d.SLIType,
		&d.TargetPercent, &d.WindowDays, &d.LatencyThresholdMs,
		&exclRaw, &d.Enabled, &d.CreatedAt, &d.UpdatedAt,
	); err != nil {
		return Definition{}, err
	}
	d.ExcludedSeverities = []string{}
	_ = json.Unmarshal(exclRaw, &d.ExcludedSeverities)
	return d, nil
}
