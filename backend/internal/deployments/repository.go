package deployments

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ChangeTypeDeployment   = "deployment"
	ChangeTypeConfigChange = "config_change"
	ChangeTypeFeatureFlag  = "feature_flag"
	ChangeTypeRollback     = "rollback"

	defaultListLimit = 50
	maxListLimit     = 200
)

var (
	// ErrInvalidChangeType indicates an unrecognized deployment/change marker category.
	ErrInvalidChangeType = errors.New("invalid deployment change_type")
	// ErrVersionRequired indicates deployment version/revision label was omitted.
	ErrVersionRequired = errors.New("version is required")
)

// IsValidChangeType reports whether ct is a supported change marker type.
func IsValidChangeType(ct string) bool {
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case ChangeTypeDeployment, ChangeTypeConfigChange, ChangeTypeFeatureFlag, ChangeTypeRollback:
		return true
	default:
		return false
	}
}

// Deployment records a service deployment or configuration change marker.
type Deployment struct {
	ID             uuid.UUID         `json:"id"`
	OrganizationID uuid.UUID         `json:"organization_id"`
	ServiceID      uuid.UUID         `json:"service_id"`
	Environment    string            `json:"environment"`
	ChangeType     string            `json:"change_type"`
	Version        string            `json:"version"`
	CommitSHA      string            `json:"commit_sha,omitempty"`
	Summary        string            `json:"summary,omitempty"`
	Actor          string            `json:"actor,omitempty"`
	Source         string            `json:"source"`
	Metadata       map[string]string `json:"metadata"`
	DeployedAt     time.Time         `json:"deployed_at"`
	CreatedAt      time.Time         `json:"created_at"`
}

// CreateParams defines validated inputs for recording a deployment or config change marker.
type CreateParams struct {
	ServiceID   uuid.UUID
	Environment string
	ChangeType  string
	Version     string
	CommitSHA   string
	Summary     string
	Actor       string
	Source      string
	Metadata    map[string]string
	DeployedAt  time.Time
}

// Repository manages tenant-scoped deployment and configuration change markers.
type Repository struct {
	pool *pgxpool.Pool
	svcs *services.Repository
}

// NewRepository constructs a deployments Repository.
func NewRepository(pool *pgxpool.Pool, svcs *services.Repository) *Repository {
	return &Repository{pool: pool, svcs: svcs}
}

// CreateDeployment validates service ownership/environment, redacts sensitive values,
// and records a deployment or configuration change marker within orgID.
func (r *Repository) CreateDeployment(ctx context.Context, orgID uuid.UUID, params CreateParams) (Deployment, error) {
	if r == nil || r.pool == nil || r.svcs == nil {
		return Deployment{}, errors.New("deployments repository unavailable")
	}

	svc, err := r.svcs.GetServiceByID(ctx, orgID, params.ServiceID)
	if err != nil {
		return Deployment{}, err
	}

	env := strings.ToLower(strings.TrimSpace(params.Environment))
	if env == "" {
		env = svc.Environment
	}
	if !services.IsValidEnvironment(env) {
		return Deployment{}, fmt.Errorf("%w: %q", services.ErrInvalidEnvironment, params.Environment)
	}
	if env != svc.Environment {
		return Deployment{}, services.ErrEnvironmentMismatch
	}

	changeType := strings.ToLower(strings.TrimSpace(params.ChangeType))
	if changeType == "" {
		changeType = ChangeTypeDeployment
	}
	if !IsValidChangeType(changeType) {
		return Deployment{}, fmt.Errorf("%w: %q", ErrInvalidChangeType, params.ChangeType)
	}

	version := strings.TrimSpace(params.Version)
	if version == "" {
		return Deployment{}, ErrVersionRequired
	}

	deployedAt := params.DeployedAt.UTC()
	if deployedAt.IsZero() {
		deployedAt = time.Now().UTC()
	}

	source := strings.TrimSpace(params.Source)
	if source == "" {
		source = "api"
	}

	meta := security.RedactMap(params.Metadata)
	if meta == nil {
		meta = map[string]string{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return Deployment{}, fmt.Errorf("marshal deployment metadata: %w", err)
	}

	row := r.pool.QueryRow(ctx, `
		INSERT INTO deployments (
			id, organization_id, service_id, environment, change_type, version, commit_sha,
			summary, actor, source, metadata, deployed_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, organization_id, service_id, environment, change_type, version, commit_sha,
		          summary, actor, source, metadata, deployed_at, created_at
	`, uuid.New(), orgID, svc.ID, env, changeType, version, strings.TrimSpace(params.CommitSHA),
		security.RedactText(strings.TrimSpace(params.Summary)), strings.TrimSpace(params.Actor),
		source, metaJSON, deployedAt)
	d, err := scanDeploymentRow(row)
	if err != nil {
		return Deployment{}, database.MapPgError("create deployment", err)
	}
	return d, nil
}

// ListDeployments lists change markers strictly within orgID with optional service and environment filters.
func (r *Repository) ListDeployments(ctx context.Context, orgID uuid.UUID, serviceID *uuid.UUID, environment string, limit, offset int) ([]Deployment, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if offset < 0 {
		offset = 0
	}

	normEnv := strings.ToLower(strings.TrimSpace(environment))
	if normEnv != "" && !services.IsValidEnvironment(normEnv) {
		return nil, fmt.Errorf("%w: %q", services.ErrInvalidEnvironment, environment)
	}

	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, service_id, environment, change_type, version, commit_sha,
		       summary, actor, source, metadata, deployed_at, created_at
		FROM deployments
		WHERE organization_id = $1
		  AND ($2::uuid IS NULL OR service_id = $2)
		  AND ($3 = '' OR environment = $3)
		ORDER BY deployed_at DESC, created_at DESC
		LIMIT $4 OFFSET $5
	`, orgID, serviceID, normEnv, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	defer rows.Close()

	var out []Deployment
	for rows.Next() {
		d, scanErr := scanDeploymentRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan deployment: %w", scanErr)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListInWindow returns change markers for serviceIDs in environment occurring within [start, end].
func (r *Repository) ListInWindow(ctx context.Context, orgID uuid.UUID, serviceIDs []uuid.UUID, environment string, start, end time.Time) ([]Deployment, error) {
	if len(serviceIDs) == 0 {
		return nil, nil
	}
	normEnv := strings.ToLower(strings.TrimSpace(environment))
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, service_id, environment, change_type, version, commit_sha,
		       summary, actor, source, metadata, deployed_at, created_at
		FROM deployments
		WHERE organization_id = $1
		  AND service_id = ANY($2::uuid[])
		  AND environment = $3
		  AND deployed_at >= $4
		  AND deployed_at <= $5
		ORDER BY deployed_at DESC
		LIMIT 100
	`, orgID, serviceIDs, normEnv, start.UTC(), end.UTC())
	if err != nil {
		return nil, fmt.Errorf("list deployments in window: %w", err)
	}
	defer rows.Close()

	var out []Deployment
	for rows.Next() {
		d, scanErr := scanDeploymentRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan windowed deployment: %w", scanErr)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanDeploymentRow(row pgx.Row) (Deployment, error) {
	var d Deployment
	var rawMeta []byte
	if err := row.Scan(
		&d.ID, &d.OrganizationID, &d.ServiceID, &d.Environment, &d.ChangeType,
		&d.Version, &d.CommitSHA, &d.Summary, &d.Actor, &d.Source, &rawMeta, &d.DeployedAt, &d.CreatedAt,
	); err != nil {
		return Deployment{}, err
	}
	if err := json.Unmarshal(rawMeta, &d.Metadata); err != nil {
		return Deployment{}, fmt.Errorf("unmarshal deployment metadata: %w", err)
	}
	return d, nil
}
