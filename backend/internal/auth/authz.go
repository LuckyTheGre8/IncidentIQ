package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/google/uuid"
)

const HeaderOrganizationID = "X-Organization-ID"

const tenantKey ctxKey = iota + 10

// Permission names an explicit capability checked against an organization role.
type Permission string

const (
	PermRead               Permission = "read"
	PermIncidentsWrite     Permission = "incidents:write"
	PermServicesWrite      Permission = "services:write"
	PermMembersManage      Permission = "members:manage"
	PermIntegrationsManage Permission = "integrations:manage"
	PermAuditRead          Permission = "audit:read"
	PermOrgManage          Permission = "org:manage"
)

var rolePermissions = map[organizations.Role]map[Permission]bool{
	organizations.RoleViewer: {
		PermRead: true,
	},
	organizations.RoleResponder: {
		PermRead:           true,
		PermIncidentsWrite: true,
	},
	organizations.RoleAdmin: {
		PermRead:               true,
		PermIncidentsWrite:     true,
		PermServicesWrite:      true,
		PermMembersManage:      true,
		PermIntegrationsManage: true,
		PermAuditRead:          true,
	},
	organizations.RoleOwner: {
		PermRead:               true,
		PermIncidentsWrite:     true,
		PermServicesWrite:      true,
		PermMembersManage:      true,
		PermIntegrationsManage: true,
		PermAuditRead:          true,
		PermOrgManage:          true,
	},
}

// HasPermission reports whether role grants perm.
func HasPermission(role organizations.Role, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	return perms[perm]
}

// TenantContext holds the server-verified organization scope and role for a request.
type TenantContext struct {
	OrganizationID uuid.UUID
	UserID         uuid.UUID
	Role           organizations.Role
}

// WithTenant attaches tc to ctx.
func WithTenant(ctx context.Context, tc TenantContext) context.Context {
	return context.WithValue(ctx, tenantKey, tc)
}

// TenantFromContext retrieves the server-verified TenantContext from ctx.
func TenantFromContext(ctx context.Context) (TenantContext, bool) {
	if ctx == nil {
		return TenantContext{}, false
	}
	tc, ok := ctx.Value(tenantKey).(TenantContext)
	return tc, ok
}

// AuditRecorder records authorization denials and security events.
type AuditRecorder interface {
	Append(ctx context.Context, params audit.AppendParams) (audit.Event, error)
}

// RequireOrgPermission verifies active membership in the target organization and checks perm.
// Client-supplied organization IDs (via path {orgID} or X-Organization-ID) are never trusted
// without a server-side membership lookup.
func RequireOrgPermission(store UserStore, recorder AuditRecorder, perm Permission, logger *slog.Logger) httpserver.Middleware {
	if logger == nil {
		logger = slog.Default()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFromContext(r.Context())
			if !ok || principal.UserID == uuid.Nil {
				httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "authentication required")
				return
			}
			if store == nil {
				httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "organization membership store unavailable")
				return
			}

			orgID, err := resolveTargetOrgID(r, store, principal.UserID)
			if err != nil {
				if errors.Is(err, errInvalidOrgID) {
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
					return
				}
				if errors.Is(err, errAmbiguousOrg) {
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
					return
				}
				if errors.Is(err, errNoActiveMembership) {
					httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "no active organization membership")
					return
				}
				logging.FromContext(r.Context(), logger).Error("failed to resolve organization scope",
					slog.String("request_id", logging.RequestIDFromContext(r.Context())),
					slog.String("error", err.Error()),
				)
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to verify organization membership")
				return
			}

			membership, err := store.GetMembership(r.Context(), orgID, principal.UserID)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					recordDeniedAudit(r.Context(), recorder, orgID, principal.UserID, r, perm, "not_a_member")
					httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "forbidden for organization")
					return
				}
				logging.FromContext(r.Context(), logger).Error("membership lookup failed",
					slog.String("request_id", logging.RequestIDFromContext(r.Context())),
					slog.String("error", err.Error()),
				)
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to verify organization membership")
				return
			}

			if membership.Status != "active" {
				recordDeniedAudit(r.Context(), recorder, orgID, principal.UserID, r, perm, "membership_inactive")
				httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "organization membership is not active")
				return
			}

			if !HasPermission(membership.Role, perm) {
				recordDeniedAudit(r.Context(), recorder, orgID, principal.UserID, r, perm, "insufficient_role")
				httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "insufficient permissions for action")
				return
			}

			ctx := WithTenant(r.Context(), TenantContext{
				OrganizationID: orgID,
				UserID:         principal.UserID,
				Role:           membership.Role,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

var (
	errInvalidOrgID       = errors.New("invalid organization identifier")
	errAmbiguousOrg       = errors.New("X-Organization-ID header is required when user belongs to multiple organizations")
	errNoActiveMembership = errors.New("no active organization membership")
)

func resolveTargetOrgID(r *http.Request, store UserStore, userID uuid.UUID) (uuid.UUID, error) {
	rawOrg := strings.TrimSpace(r.PathValue("orgID"))
	if rawOrg == "" {
		rawOrg = strings.TrimSpace(r.Header.Get(HeaderOrganizationID))
	}
	if rawOrg != "" {
		id, err := uuid.Parse(rawOrg)
		if err != nil {
			return uuid.Nil, errInvalidOrgID
		}
		return id, nil
	}

	memberships, err := store.ListActiveMembershipsByUser(r.Context(), userID)
	if err != nil {
		return uuid.Nil, err
	}
	if len(memberships) == 0 {
		return uuid.Nil, errNoActiveMembership
	}
	if len(memberships) > 1 {
		return uuid.Nil, errAmbiguousOrg
	}
	return memberships[0].OrganizationID, nil
}

func recordDeniedAudit(ctx context.Context, recorder AuditRecorder, orgID, userID uuid.UUID, r *http.Request, perm Permission, reason string) {
	if recorder == nil {
		return
	}
	// Best-effort audit logging; failure (e.g. non-existent target orgID) must not leak info or alter 403 response.
	_, _ = recorder.Append(ctx, audit.AppendParams{
		OrganizationID: orgID,
		ActorUserID:    &userID,
		ActorType:      "user",
		Action:         "authz.denied",
		ResourceType:   "http_route",
		ResourceID:     r.Method + " " + r.URL.Path,
		Outcome:        "denied",
		RequestID:      logging.RequestIDFromContext(ctx),
		Metadata: map[string]any{
			"required_permission": string(perm),
			"reason":              reason,
		},
	})
}
