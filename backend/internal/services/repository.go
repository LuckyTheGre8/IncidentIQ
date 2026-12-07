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

	ProvenanceDeclared = "declared"
	ProvenanceObserved = "observed"
)

var (
	ErrInvalidEnvironment  = errors.New("invalid service environment")
	ErrInvalidTier         = errors.New("invalid service tier")
	ErrInvalidProvenance   = errors.New("invalid dependency provenance")
	ErrSelfDependency      = fmt.Errorf("%w: service cannot depend on itself", database.ErrConstraintViolation)
	ErrEnvironmentMismatch = errors.New("service environment does not match dependency environment")
)

// IsValidEnvironment reports whether env is one of IncidentIQ's allowed service environments.
func IsValidEnvironment(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "production", "staging", "development", "demo":
		return true
	default:
		return false
	}
}

// IsValidTier reports whether tier is an allowed service criticality tier.
func IsValidTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "critical", "high", "standard", "low":
		return true
	default:
		return false
	}
}

// IsValidProvenance reports whether provenance is declared or observed.
func IsValidProvenance(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case ProvenanceDeclared, ProvenanceObserved:
		return true
	default:
		return false
	}
}

// Service represents a monitored software service belonging to an organization.
type Service struct {
	ID             uuid.UUID         `json:"id"`
	OrganizationID uuid.UUID         `json:"organization_id"`
	Slug           string            `json:"slug"`
	Name           string            `json:"name"`
	Environment    string            `json:"environment"`
	Tier           string            `json:"tier"`
	OwnerTeam      string            `json:"owner_team"`
	RunbookURL     string            `json:"runbook_url"`
	Tags           map[string]string `json:"tags"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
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

// UpdateServiceParams updates service ownership, tier, and runbook attributes.
type UpdateServiceParams struct {
	Name       *string
	Tier       *string
	OwnerTeam  *string
	RunbookURL *string
	Tags       map[string]string
}

// Dependency represents a directed dependency edge between two services in the same organization.
type Dependency struct {
	ID              uuid.UUID `json:"id"`
	OrganizationID  uuid.UUID `json:"organization_id"`
	SourceServiceID uuid.UUID `json:"source_service_id"`
	TargetServiceID uuid.UUID `json:"target_service_id"`
	Environment     string    `json:"environment"`
	Provenance      string    `json:"provenance"`
	CreatedAt       time.Time `json:"created_at"`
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
	env := strings.ToLower(strings.TrimSpace(params.Environment))
	if !IsValidEnvironment(env) {
		return Service{}, fmt.Errorf("%w: %q", ErrInvalidEnvironment, params.Environment)
	}
	tier := strings.ToLower(strings.TrimSpace(params.Tier))
	if tier == "" {
		tier = "standard"
	}
	if !IsValidTier(tier) {
		return Service{}, fmt.Errorf("%w: %q", ErrInvalidTier, params.Tier)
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
	`, id, orgID, strings.ToLower(strings.TrimSpace(params.Slug)), strings.TrimSpace(params.Name), env, tier, strings.TrimSpace(params.OwnerTeam), strings.TrimSpace(params.RunbookURL), tagsJSON).Scan(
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

// UpdateService updates mutable ownership, tier, and runbook attributes strictly within orgID.
func (r *Repository) UpdateService(ctx context.Context, orgID, serviceID uuid.UUID, params UpdateServiceParams) (Service, error) {
	cur, err := r.GetServiceByID(ctx, orgID, serviceID)
	if err != nil {
		return Service{}, err
	}

	if params.Name != nil {
		cur.Name = strings.TrimSpace(*params.Name)
	}
	if params.Tier != nil {
		tier := strings.ToLower(strings.TrimSpace(*params.Tier))
		if !IsValidTier(tier) {
			return Service{}, fmt.Errorf("%w: %q", ErrInvalidTier, *params.Tier)
		}
		cur.Tier = tier
	}
	if params.OwnerTeam != nil {
		cur.OwnerTeam = strings.TrimSpace(*params.OwnerTeam)
	}
	if params.RunbookURL != nil {
		cur.RunbookURL = strings.TrimSpace(*params.RunbookURL)
	}
	if params.Tags != nil {
		cur.Tags = params.Tags
	}
	if cur.Tags == nil {
		cur.Tags = map[string]string{}
	}
	tagsJSON, err := json.Marshal(cur.Tags)
	if err != nil {
		return Service{}, fmt.Errorf("marshal service tags: %w", err)
	}

	var updated Service
	var rawTags []byte
	err = r.pool.QueryRow(ctx, `
		UPDATE services
		SET name = $1,
		    tier = $2,
		    owner_team = $3,
		    runbook_url = $4,
		    tags = $5,
		    updated_at = NOW()
		WHERE organization_id = $6 AND id = $7
		RETURNING id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
	`, cur.Name, cur.Tier, cur.OwnerTeam, cur.RunbookURL, tagsJSON, orgID, serviceID).Scan(
		&updated.ID, &updated.OrganizationID, &updated.Slug, &updated.Name, &updated.Environment,
		&updated.Tier, &updated.OwnerTeam, &updated.RunbookURL, &rawTags, &updated.CreatedAt, &updated.UpdatedAt,
	)
	if err != nil {
		return Service{}, database.MapPgError("update service", err)
	}
	if err := json.Unmarshal(rawTags, &updated.Tags); err != nil {
		return Service{}, fmt.Errorf("unmarshal service tags: %w", err)
	}
	return updated, nil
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
	return r.ListServicesByEnvironment(ctx, orgID, "", limit, offset)
}

// ListServicesByEnvironment lists services belonging to orgID, optionally filtered by environment.
func (r *Repository) ListServicesByEnvironment(ctx context.Context, orgID uuid.UUID, env string, limit, offset int) ([]Service, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if offset < 0 {
		offset = 0
	}

	normalizedEnv := strings.ToLower(strings.TrimSpace(env))
	if normalizedEnv != "" && !IsValidEnvironment(normalizedEnv) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidEnvironment, env)
	}

	var rows pgx.Rows
	var err error
	if normalizedEnv != "" {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
			FROM services
			WHERE organization_id = $1 AND environment = $2
			ORDER BY slug ASC, environment ASC
			LIMIT $3 OFFSET $4
		`, orgID, normalizedEnv, limit, offset)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, slug, name, environment, tier, owner_team, runbook_url, tags, created_at, updated_at
			FROM services
			WHERE organization_id = $1
			ORDER BY slug ASC, environment ASC
			LIMIT $2 OFFSET $3
		`, orgID, limit, offset)
	}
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
	normEnv := strings.ToLower(strings.TrimSpace(env))
	if !IsValidEnvironment(normEnv) {
		return Dependency{}, fmt.Errorf("%w: %q", ErrInvalidEnvironment, env)
	}
	normProv := strings.ToLower(strings.TrimSpace(provenance))
	if !IsValidProvenance(normProv) {
		return Dependency{}, fmt.Errorf("%w: %q", ErrInvalidProvenance, provenance)
	}
	if sourceServiceID == targetServiceID {
		return Dependency{}, ErrSelfDependency
	}

	srcSvc, srcErr := r.GetServiceByID(ctx, orgID, sourceServiceID)
	if srcErr != nil && !errors.Is(srcErr, database.ErrNotFound) {
		return Dependency{}, srcErr
	}
	tgtSvc, tgtErr := r.GetServiceByID(ctx, orgID, targetServiceID)
	if tgtErr != nil && !errors.Is(tgtErr, database.ErrNotFound) {
		return Dependency{}, tgtErr
	}
	if srcErr == nil && tgtErr == nil && (srcSvc.Environment != normEnv || tgtSvc.Environment != normEnv) {
		return Dependency{}, ErrEnvironmentMismatch
	}

	id := uuid.New()
	var dep Dependency
	err := r.pool.QueryRow(ctx, `
		INSERT INTO service_dependencies (id, organization_id, source_service_id, target_service_id, environment, provenance)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
	`, id, orgID, sourceServiceID, targetServiceID, normEnv, normProv).Scan(
		&dep.ID, &dep.OrganizationID, &dep.SourceServiceID, &dep.TargetServiceID, &dep.Environment, &dep.Provenance, &dep.CreatedAt,
	)
	if err != nil {
		return Dependency{}, database.MapPgError("add service dependency", err)
	}
	return dep, nil
}

// AddDependencyIdempotent inserts a declared or observed dependency edge and returns
// the existing edge cleanly when the same provenance edge already exists.
func (r *Repository) AddDependencyIdempotent(ctx context.Context, orgID, sourceServiceID, targetServiceID uuid.UUID, env, provenance string) (Dependency, bool, error) {
	dep, err := r.AddDependency(ctx, orgID, sourceServiceID, targetServiceID, env, provenance)
	if err == nil {
		return dep, true, nil
	}
	if !errors.Is(err, database.ErrConflict) {
		return Dependency{}, false, err
	}

	var existing Dependency
	getErr := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
		FROM service_dependencies
		WHERE organization_id = $1
		  AND source_service_id = $2
		  AND target_service_id = $3
		  AND environment = $4
		  AND provenance = $5
	`, orgID, sourceServiceID, targetServiceID, strings.ToLower(strings.TrimSpace(env)), strings.ToLower(strings.TrimSpace(provenance))).Scan(
		&existing.ID, &existing.OrganizationID, &existing.SourceServiceID, &existing.TargetServiceID, &existing.Environment, &existing.Provenance, &existing.CreatedAt,
	)
	if getErr != nil {
		return Dependency{}, false, fmt.Errorf("fetch existing dependency: %w", getErr)
	}
	return existing, false, nil
}

// ListDependencies returns dependency edges scoped exclusively to orgID.
func (r *Repository) ListDependencies(ctx context.Context, orgID uuid.UUID) ([]Dependency, error) {
	return r.ListDependenciesByEnvironment(ctx, orgID, "")
}

// ListDependenciesByEnvironment returns dependency edges within orgID, optionally filtered by environment.
func (r *Repository) ListDependenciesByEnvironment(ctx context.Context, orgID uuid.UUID, env string) ([]Dependency, error) {
	normEnv := strings.ToLower(strings.TrimSpace(env))
	if normEnv != "" && !IsValidEnvironment(normEnv) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidEnvironment, env)
	}

	var rows pgx.Rows
	var err error
	if normEnv != "" {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
			FROM service_dependencies
			WHERE organization_id = $1 AND environment = $2
			ORDER BY created_at ASC
		`, orgID, normEnv)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, organization_id, source_service_id, target_service_id, environment, provenance, created_at
			FROM service_dependencies
			WHERE organization_id = $1
			ORDER BY created_at ASC
		`, orgID)
	}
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

// ListServiceDependencies returns upstream (callers -> serviceID) and downstream (serviceID -> targets)
// edges strictly within orgID.
func (r *Repository) ListServiceDependencies(ctx context.Context, orgID, serviceID uuid.UUID) (upstream []Dependency, downstream []Dependency, err error) {
	all, err := r.ListDependencies(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	for _, dep := range all {
		if dep.TargetServiceID == serviceID {
			upstream = append(upstream, dep)
		}
		if dep.SourceServiceID == serviceID {
			downstream = append(downstream, dep)
		}
	}
	return upstream, downstream, nil
}
