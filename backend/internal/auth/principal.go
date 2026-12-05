package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/google/uuid"
)

type ctxKey int

const principalKey ctxKey = iota + 1

// Authentication sentinel errors.
var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrInvalidToken    = errors.New("invalid or expired authentication token")
)

// Principal represents an authenticated caller attached to a request context.
type Principal struct {
	UserID      uuid.UUID `json:"user_id,omitempty"`
	Subject     string    `json:"subject"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	AuthMethod  string    `json:"auth_method"`
}

// Authenticator verifies credentials from an incoming HTTP request.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (Principal, error)
}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalKey).(Principal)
	return p, ok
}

// ExtractBearerToken parses an HTTP Authorization Bearer token without exposing it.
func ExtractBearerToken(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrUnauthenticated
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return "", ErrUnauthenticated
	}
	parts := strings.SplitN(authz, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrInvalidToken
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", ErrInvalidToken
	}
	return token, nil
}

// RequireAuth authenticates requests via authn and returns 401 JSON errors on failure.
func RequireAuth(authn Authenticator, logger *slog.Logger) httpserver.Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authn == nil {
				httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "authentication is not configured")
				return
			}
			principal, err := authn.Authenticate(r.Context(), r)
			if err != nil {
				logging.FromContext(r.Context(), logger).Warn("authentication failed",
					slog.String("request_id", logging.RequestIDFromContext(r.Context())),
					slog.String("path", r.URL.Path),
				)
				httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "authentication required")
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
		})
	}
}
