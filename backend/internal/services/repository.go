package services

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

// Service represents a monitored software service belonging to an organization.
type Service struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	Slug           string
	Name           string
	Environment    string
	Tier           string
	OwnerTeam      string
	RunbookURL     string
	Tags           map[string]string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// CreateServiceParams defines validated inputs for registering a service.
type CreateServiceParams struct {
	Slug        string
	Name        string
	Environment string
	Tier        string
	OwnerTeam   string
	RunbookURL  string
	Tags        map[string]string
}

// Dependency represents a directed dependency edge between two services in the same organization.
type Dependency struct {
	ID              uuid.UUID
	OrganizationID  uuid.UUID
	SourceServiceID uuid.UUID
	TargetServiceID uuid.UUID
	Environment     string
	Provenance      string
	CreatedAt       time.Time
}

// Repository manages tenant-scoped services and dependency edges.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a services Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// CreateService registers a new service within orgID.
func (r *Repository) CreateService(ctx context.Context, orgID uuid.UUID, params CreateServiceParams) (Service, error) {
	tier := strings.TrimSpace(params.Tier)
	if tier == "" {
		tier = "standard"
	}
	tags := params.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Service{}, fmt.Errorf("marshal service tags: %w", err)
	}

	id := uuid.New()
	var svc Service
	var rawTags []byte
	err = r.pool.QueryRow(ctx, `
		INSERT INTO services (id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
	`, id, orgID, strings.TrimSpace(params.Slug), strings.TrimSpace(params.Name), strings.TrimSpace(params.Environment), tier, strings.TrimSpace(params.OwnerTeam), strings.TrimSpace(params.RunbookURL), tagsJSON).Scan(
		&svc.ID, &svc.OrganizationID, &svc.Slug, &svc.Name, &svc.Environment, &svc.Tier, &svc.OwnerTeam, &svc.RunbookURL, &rawTags, &svc.CreatedAt, &svc.UpdatedAt,
	)
	if err != nil {
		return Service{}, database.MapPgError("create service", err)
	}
	if err := json.Unmarshal(rawTags, &svc.Tags); err != nil {
		return Service{}, fmt.Errorf("unmarshal service tags: %w", err)
	}
	return svc, nil
}

// GetServiceByID fetches a service strictly within orgID.
func (r *Repository) GetServiceByID(ctx context.Context, orgID, serviceID uuid.UUID) (Service, error) {
	var svc Service
	var rawTags []byte
	err := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
		FROM services
		WHERE organization_id = $1 AND id = $2
	`, orgID, serviceID).Scan(
		&svc.ID, &svc.OrganizationID, &svc.Slug, &svc.Name, &svc.Environment, &svc.Tier, &svc.OwnerTeam, &svc.RunbookURL, &rawTags, &svc.CreatedAt, &svc.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Service{}, database.ErrNotFound
		}
		return Service{}, fmt.Errorf("get service: %w", err)
	}
	if err := json.Unmarshal(rawTags, &svc.Tags); err != nil {
		return Service{}, fmt.Errorf("unmarshal service tags: %w", err)
	}
	return svc, nil
}

// ListServices lists services belonging exclusively to orgID with bounded pagination.
func (r *Repository) ListServices(ctx context.Context, orgID uuid.UUID, limit, offset int) ([]Service, error) {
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
		SELECT id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
		FROM services
		WHERE organization_id = $1
		ORDER BY slug ASC, environment ASC
		LIMIT $2 OFFSET $3
	`, orgID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	defer rows.Close()

	var out []Service
	for rows.Next() {
		var svc Service
		var rawTags []byte
		if err := rows.Scan(&svc.ID, &svc.OrganizationID, &svc.Slug, &svc.Name, &svc.Environment, &svc.Tier, &svc.OwnerTeam, &svc.RunbookURL, &rawTags, &svc.CreatedAt, &svc.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan service: %w", err)
		}
		if err := json.Unmarshal(rawTags, &svc.Tags); err != nil {
			return nil, fmt.Errorf("unmarshal service tags: %w", err)
		}
		out = append(out, svc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate services: %w", err)
	}
	return out, nil
}

// ResolveServiceIDTx looks up a registered service ID strictly within orgID inside an active transaction.
// Returns (nil, nil) if slug is empty or no matching service is registered.
func (r *Repository) ResolveServiceIDTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, slug, environment string) (*uuid.UUID, error) {
	normalizedSlug := strings.ToLower(strings.TrimSpace(slug))
	if normalizedSlug == "" || tx == nil {
		return nil, nil
	}
	normalizedEnv := strings.ToLower(strings.TrimSpace(environment))

	var serviceID uuid.UUID
	var err error
	if normalizedEnv != "" {
		err = tx.QueryRow(ctx, `
			SELECT id
			FROM services
			WHERE organization_id = $1 AND slug = $2 AND environment = $3
			LIMIT 1
		`, orgID, normalizedSlug, normalizedEnv).Scan(&serviceID)
	} else {
		err = tx.QueryRow(ctx, `
			SELECT id
			FROM services
			WHERE organization_id = $1 AND slug = $2
			ORDER BY CASE environment
				WHEN 'production' THEN 0
				WHEN 'staging' THEN 1
				WHEN 'demo' THEN 2
				ELSE 3
			END, created_at ASC
			LIMIT 1
		`, orgID, normalizedSlug).Scan(&serviceID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("resolve service id: %w", err)
	}
	return &serviceID, nil
}

// AddDependency records a directed service dependency edge strictly within orgID.
func (r *Repository) AddDependency(ctx context.Context, orgID, sourceServiceID, targetServiceID uuid.UUID, env, provenance string) (Dependency, error) {
	id := uuid.New()
	var dep Dependency
	err := r.pool.QueryRow(ctx, `
		INSERT INTO service_dependencies (id, organization_id, source_service_id, target_service_id, environment, provenance)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
	`, id, orgID, sourceServiceID, targetServiceID, env, provenance).Scan(
		&dep.ID, &dep.OrganizationID, &dep.SourceServiceID, &dep.TargetServiceID, &dep.Environment, &dep.Provenance, &dep.CreatedAt,
	)
	if err != nil {
		return Dependency{}, database.MapPgError("add service dependency", err)
	}
	return dep, nil
}

// ListDependencies returns dependency edges scoped exclusively to orgID.
func (r *Repository) ListDependencies(ctx context.Context, orgID uuid.UUID) ([]Dependency, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
		FROM service_dependencies
		WHERE organization_id = $1
		ORDER BY created_at ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list service dependencies: %w", err)
	}
	defer rows.Close()

	var out []Dependency
	for rows.Next() {
		var dep Dependency
		if err := rows.Scan(&dep.ID, &dep.OrganizationID, &dep.SourceServiceID, &dep.TargetServiceID, &dep.Environment, &dep.Provenance, &dep.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan service dependency: %w", err)
		}
		out = append(out, dep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate service dependencies: %w", err)
	}
	return out, nil
}
