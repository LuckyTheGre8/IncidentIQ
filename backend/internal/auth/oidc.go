package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const oidcDiscoveryTimeout = 10 * time.Second

// OIDCAuthenticator verifies production OpenID Connect Bearer ID tokens.
type OIDCAuthenticator struct {
	verifier *oidc.IDTokenVerifier
}

type oidcClaims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified *bool  `json:"email_verified"`
	Name          string `json:"name"`
}

// NewOIDCAuthenticator initializes an OIDC provider and ID token verifier from issuerURL.
// An optional httpClient may be supplied (for example, in integration tests).
func NewOIDCAuthenticator(ctx context.Context, issuerURL, audience string, httpClient *http.Client) (*OIDCAuthenticator, error) {
	issuerURL = strings.TrimSpace(issuerURL)
	audience = strings.TrimSpace(audience)
	if issuerURL == "" {
		return nil, errors.New("OIDC issuer URL is required")
	}
	if audience == "" {
		return nil, errors.New("OIDC audience is required")
	}

	discCtx, cancel := context.WithTimeout(ctx, oidcDiscoveryTimeout)
	defer cancel()
	if httpClient != nil {
		discCtx = oidc.ClientContext(discCtx, httpClient)
	}

	provider, err := oidc.NewProvider(discCtx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider %q: %w", issuerURL, err)
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: audience,
	})

	return &OIDCAuthenticator{verifier: verifier}, nil
}

// Authenticate verifies a Bearer OIDC ID token and extracts the caller Principal.
func (a *OIDCAuthenticator) Authenticate(ctx context.Context, r *http.Request) (Principal, error) {
	rawToken, err := ExtractBearerToken(r)
	if err != nil {
		return Principal{}, err
	}

	idToken, err := a.verifier.Verify(ctx, rawToken)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	var claims oidcClaims
	if err := idToken.Claims(&claims); err != nil {
		return Principal{}, fmt.Errorf("%w: decode claims", ErrInvalidToken)
	}

	sub := strings.TrimSpace(claims.Subject)
	if sub == "" {
		sub = strings.TrimSpace(idToken.Subject)
	}
	if sub == "" {
		return Principal{}, fmt.Errorf("%w: missing subject", ErrInvalidToken)
	}

	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return Principal{}, fmt.Errorf("%w: email is not verified", ErrInvalidToken)
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		return Principal{}, fmt.Errorf("%w: missing email claim", ErrInvalidToken)
	}

	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = email
	}

	return Principal{
		Subject:     sub,
		Email:       email,
		DisplayName: name,
		AuthMethod:  "oidc",
	}, nil
}
