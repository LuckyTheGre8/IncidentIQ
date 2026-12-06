package organizations

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrAmbiguousOrganization is returned when single-organization resolution finds multiple active organizations.
var ErrAmbiguousOrganization = errors.New("multiple active organizations exist; explicit organization scope is required")

// Role defines a tenant-scoped RBAC role.
type Role string

const (
	RoleOwner     Role = "owner"
	RoleAdmin     Role = "admin"
	RoleResponder Role = "responder"
	RoleViewer    Role = "viewer"
)

// Organization represents a tenant boundary in IncidentIQ.
type Organization struct {
	ID        uuid.UUID
	Slug      string
	Name      string
	Status    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// User represents an authenticated human operator.
type User struct {
	ID          uuid.UUID
	Email       string
	DisplayName string
	OIDCSubject *string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Membership links a user to an organization with a role.
type Membership struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	UserID         uuid.UUID
	Role           Role
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// MembershipSummary includes organization metadata alongside a user's membership.
type MembershipSummary struct {
	OrganizationID   uuid.UUID `json:"organization_id"`
	OrganizationSlug string    `json:"organization_slug"`
	OrganizationName string    `json:"organization_name"`
	Role             Role      `json:"role"`
	Status           string    `json:"status"`
}

// Repository manages organizations, users, and tenant-scoped memberships.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates an organizations Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// CreateOrganization creates a new active organization.
func (r *Repository) CreateOrganization(ctx context.Context, slug, name string) (Organization, error) {
	id := uuid.New()
	var org Organization
	err := r.pool.QueryRow(ctx, `
		INSERT INTO organizations (id, slug, name)
		VALUES ($1, $2, $3)
		RETURNING id, slug, name, status, created_at, updated_at
	`, id, strings.TrimSpace(slug), strings.TrimSpace(name)).Scan(
		&org.ID, &org.Slug, &org.Name, &org.Status, &org.CreatedAt, &org.UpdatedAt,
	)
	if err != nil {
		return Organization{}, database.MapPgError("create organization", err)
	}
	return org, nil
}

// GetOrganizationByID returns an organization by its UUID.
func (r *Repository) GetOrganizationByID(ctx context.Context, orgID uuid.UUID) (Organization, error) {
	var org Organization
	err := r.pool.QueryRow(ctx, `
		SELECT id, slug, name, status, created_at, updated_at
		FROM organizations
		WHERE id = $1
	`, orgID).Scan(&org.ID, &org.Slug, &org.Name, &org.Status, &org.CreatedAt, &org.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Organization{}, database.ErrNotFound
		}
		return Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return org, nil
}

// GetActiveOrganizationByID returns an active organization by its UUID.
func (r *Repository) GetActiveOrganizationByID(ctx context.Context, orgID uuid.UUID) (Organization, error) {
	var org Organization
	err := r.pool.QueryRow(ctx, `
		SELECT id, slug, name, status, created_at, updated_at
		FROM organizations
		WHERE id = $1 AND status = 'active'
	`, orgID).Scan(&org.ID, &org.Slug, &org.Name, &org.Status, &org.CreatedAt, &org.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Organization{}, database.ErrNotFound
		}
		return Organization{}, fmt.Errorf("get active organization by id: %w", err)
	}
	return org, nil
}

// GetActiveOrganizationBySlug returns an active organization by its slug.
func (r *Repository) GetActiveOrganizationBySlug(ctx context.Context, slug string) (Organization, error) {
	var org Organization
	err := r.pool.QueryRow(ctx, `
		SELECT id, slug, name, status, created_at, updated_at
		FROM organizations
		WHERE slug = $1 AND status = 'active'
	`, strings.TrimSpace(strings.ToLower(slug))).Scan(&org.ID, &org.Slug, &org.Name, &org.Status, &org.CreatedAt, &org.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Organization{}, database.ErrNotFound
		}
		return Organization{}, fmt.Errorf("get active organization by slug: %w", err)
	}
	return org, nil
}

// ResolveSingleActiveOrganization returns the sole active organization or ErrAmbiguousOrganization / database.ErrNotFound.
func (r *Repository) ResolveSingleActiveOrganization(ctx context.Context) (Organization, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, slug, name, status, created_at, updated_at
		FROM organizations
		WHERE status = 'active'
		ORDER BY created_at ASC
		LIMIT 2
	`)
	if err != nil {
		return Organization{}, fmt.Errorf("resolve single active organization: %w", err)
	}
	defer rows.Close()

	var orgs []Organization
	for rows.Next() {
		var org Organization
		if err := rows.Scan(&org.ID, &org.Slug, &org.Name, &org.Status, &org.CreatedAt, &org.UpdatedAt); err != nil {
			return Organization{}, fmt.Errorf("scan active organization: %w", err)
		}
		orgs = append(orgs, org)
	}
	if err := rows.Err(); err != nil {
		return Organization{}, fmt.Errorf("iterate active organizations: %w", err)
	}
	if len(orgs) == 0 {
		return Organization{}, database.ErrNotFound
	}
	if len(orgs) > 1 {
		return Organization{}, ErrAmbiguousOrganization
	}
	return orgs[0], nil
}

// CreateUser creates a new user record with normalized lowercase email.
func (r *Repository) CreateUser(ctx context.Context, email, displayName string, oidcSubject *string) (User, error) {
	id := uuid.New()
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	var u User
	err := r.pool.QueryRow(ctx, `
		INSERT INTO users (id, email, display_name, oidc_subject)
		VALUES ($1, $2, $3, $4)
		RETURNING id, email, display_name, oidc_subject, status, created_at, updated_at
	`, id, normalizedEmail, strings.TrimSpace(displayName), oidcSubject).Scan(
		&u.ID, &u.Email, &u.DisplayName, &u.OIDCSubject, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return User{}, database.MapPgError("create user", err)
	}
	return u, nil
}

// AddMembership adds a user to an organization with the given role and status.
func (r *Repository) AddMembership(ctx context.Context, orgID, userID uuid.UUID, role Role, status string) (Membership, error) {
	if status == "" {
		status = "active"
	}
	id := uuid.New()
	var m Membership
	err := r.pool.QueryRow(ctx, `
		INSERT INTO organization_memberships (id, organization_id, user_id, role, status)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, organization_id, user_id, role, status, created_at, updated_at
	`, id, orgID, userID, string(role), status).Scan(
		&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return Membership{}, database.MapPgError("add membership", err)
	}
	return m, nil
}

// GetMembership returns a user's membership strictly within orgID.
func (r *Repository) GetMembership(ctx context.Context, orgID, userID uuid.UUID) (Membership, error) {
	var m Membership
	err := r.pool.QueryRow(ctx, `
		SELECT id, organization_id, user_id, role, status, created_at, updated_at
		FROM organization_memberships
		WHERE organization_id = $1 AND user_id = $2
	`, orgID, userID).Scan(
		&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Membership{}, database.ErrNotFound
		}
		return Membership{}, fmt.Errorf("get membership: %w", err)
	}
	return m, nil
}

// ListMembershipsByOrg returns memberships scoped exclusively to orgID.
func (r *Repository) ListMembershipsByOrg(ctx context.Context, orgID uuid.UUID) ([]Membership, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, user_id, role, status, created_at, updated_at
		FROM organization_memberships
		WHERE organization_id = $1
		ORDER BY created_at ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list memberships: %w", err)
	}
	defer rows.Close()

	var out []Membership
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan membership: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate memberships: %w", err)
	}
	return out, nil
}

// GetActiveUserByOIDCOrEmail resolves an active user by OIDC subject first, then lowercase email.
func (r *Repository) GetActiveUserByOIDCOrEmail(ctx context.Context, subject, email string) (User, error) {
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	var u User
	err := r.pool.QueryRow(ctx, `
		SELECT id, email, display_name, oidc_subject, status, created_at, updated_at
		FROM users
		WHERE status = 'active'
		  AND (
		    ($1 <> '' AND oidc_subject = $1)
		    OR ($2 <> '' AND email = $2)
		  )
		ORDER BY CASE WHEN ($1 <> '' AND oidc_subject = $1) THEN 0 ELSE 1 END
		LIMIT 1
	`, strings.TrimSpace(subject), normalizedEmail).Scan(
		&u.ID, &u.Email, &u.DisplayName, &u.OIDCSubject, &u.Status, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, database.ErrNotFound
		}
		return User{}, fmt.Errorf("resolve active user: %w", err)
	}
	return u, nil
}

// ListActiveMembershipsByUser returns active memberships across active organizations for userID.
func (r *Repository) ListActiveMembershipsByUser(ctx context.Context, userID uuid.UUID) ([]MembershipSummary, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT o.id, o.slug, o.name, m.role, m.status
		FROM organization_memberships m
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.user_id = $1
		  AND m.status = 'active'
		  AND o.status = 'active'
		ORDER BY o.slug ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user memberships: %w", err)
	}
	defer rows.Close()

	var out []MembershipSummary
	for rows.Next() {
		var item MembershipSummary
		if err := rows.Scan(&item.OrganizationID, &item.OrganizationSlug, &item.OrganizationName, &item.Role, &item.Status); err != nil {
			return nil, fmt.Errorf("scan user membership: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user memberships: %w", err)
	}
	return out, nil
}
