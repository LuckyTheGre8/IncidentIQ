package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/google/uuid"
)

// UserStore resolves authenticated principals to persisted users and memberships.
type UserStore interface {
	GetActiveUserByOIDCOrEmail(ctx context.Context, subject, email string) (organizations.User, error)
	ListActiveMembershipsByUser(ctx context.Context, userID uuid.UUID) ([]organizations.MembershipSummary, error)
	GetMembership(ctx context.Context, orgID, userID uuid.UUID) (organizations.Membership, error)
}

// NewAuthenticatorFromConfig constructs the active Authenticator from validated config.
// Production always uses OIDC and never allows LocalDevAuthenticator.
func NewAuthenticatorFromConfig(ctx context.Context, cfg config.Config, httpClient *http.Client) (Authenticator, error) {
	if cfg.Env == config.EnvProduction {
		if cfg.LocalDevAuthEnabled {
			return nil, errors.New("refusing to start in production with local dev auth enabled")
		}
		return NewOIDCAuthenticator(ctx, cfg.OIDCIssuerURL, cfg.OIDCAudience, httpClient)
	}
	if cfg.OIDCIssuerURL != "" && cfg.OIDCAudience != "" {
		return NewOIDCAuthenticator(ctx, cfg.OIDCIssuerURL, cfg.OIDCAudience, httpClient)
	}
	if cfg.LocalDevAuthEnabled {
		return NewLocalDevAuthenticator(cfg.Env, cfg.LocalDevAuthEnabled, cfg.LocalDevAuthSecret.Value())
	}
	return nil, nil
}

// ResolveUser resolves Principal.UserID from store after authentication.
// If store is nil, requests proceed with the token Principal only (for DB-less smoke tests).
func ResolveUser(store UserStore, logger *slog.Logger) httpserver.Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := PrincipalFromContext(r.Context())
			if !ok {
				httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "authentication required")
				return
			}
			if store == nil {
				next.ServeHTTP(w, r)
				return
			}

			user, err := store.GetActiveUserByOIDCOrEmail(r.Context(), principal.Subject, principal.Email)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					logging.FromContext(r.Context(), logger).Warn("authenticated identity has no active user record",
						slog.String("request_id", logging.RequestIDFromContext(r.Context())),
						slog.String("auth_method", principal.AuthMethod),
					)
					httpserver.WriteError(w, r, http.StatusForbidden, httpserver.CodeForbidden, "user account is not provisioned or active")
					return
				}
				logging.FromContext(r.Context(), logger).Error("failed to resolve user",
					slog.String("request_id", logging.RequestIDFromContext(r.Context())),
					slog.String("error", err.Error()),
				)
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to resolve user")
				return
			}

			principal.UserID = user.ID
			principal.Email = user.Email
			principal.DisplayName = user.DisplayName
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
		})
	}
}

// MeResponse represents the authenticated caller's profile and active organization memberships.
type MeResponse struct {
	User        Principal                         `json:"user"`
	Memberships []organizations.MembershipSummary `json:"memberships"`
}

// MeHandler handles GET /api/v1/me without exposing sensitive configuration or secrets.
func MeHandler(store UserStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok {
			httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "authentication required")
			return
		}

		memberships := []organizations.MembershipSummary{}
		if store != nil && principal.UserID != uuid.Nil {
			list, err := store.ListActiveMembershipsByUser(r.Context(), principal.UserID)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to load memberships")
				return
			}
			if list != nil {
				memberships = list
			}
		}

		httpserver.WriteJSON(w, http.StatusOK, MeResponse{
			User:        principal,
			Memberships: memberships,
		})
	}
}
