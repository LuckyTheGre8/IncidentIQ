package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
)

const (
	devTokenPrefix = "iqdev"
	minDevSecret   = 16
)

// LocalDevAuthenticator signs and verifies HMAC-SHA256 bearer tokens strictly for
// non-production local development and automated tests.
type LocalDevAuthenticator struct {
	secret []byte
	now    func() time.Time
}

type devTokenPayload struct {
	Subject     string `json:"sub"`
	Email       string `json:"email"`
	DisplayName string `json:"name,omitempty"`
	ExpiresAt   int64  `json:"exp"`
}

// NewLocalDevAuthenticator creates a local-dev authenticator, refusing production or disabled states.
func NewLocalDevAuthenticator(env string, enabled bool, signingSecret string) (*LocalDevAuthenticator, error) {
	if env == config.EnvProduction {
		return nil, errors.New("local development authentication cannot be enabled in production")
	}
	if !enabled {
		return nil, errors.New("local development authentication is disabled")
	}
	if len(signingSecret) < minDevSecret {
		return nil, fmt.Errorf("local development signing secret must be at least %d characters", minDevSecret)
	}
	return &LocalDevAuthenticator{
		secret: []byte(signingSecret),
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// IssueToken creates a signed development-only bearer token valid for ttl.
func (a *LocalDevAuthenticator) IssueToken(subject, email, displayName string, ttl time.Duration) (string, error) {
	subject = strings.TrimSpace(subject)
	email = strings.ToLower(strings.TrimSpace(email))
	if subject == "" || email == "" {
		return "", errors.New("subject and email are required")
	}
	if ttl <= 0 {
		ttl = time.Hour
	}

	rawPayload, err := json.Marshal(devTokenPayload{
		Subject:     subject,
		Email:       email,
		DisplayName: strings.TrimSpace(displayName),
		ExpiresAt:   a.now().Add(ttl).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("marshal dev token payload: %w", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(rawPayload)
	sig := a.sign(encoded)
	return devTokenPrefix + "." + encoded + "." + sig, nil
}

// Authenticate verifies a signed local development bearer token.
func (a *LocalDevAuthenticator) Authenticate(_ context.Context, r *http.Request) (Principal, error) {
	rawToken, err := ExtractBearerToken(r)
	if err != nil {
		return Principal{}, err
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] != devTokenPrefix {
		return Principal{}, ErrInvalidToken
	}

	expectedSig := a.sign(parts[1])
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return Principal{}, ErrInvalidToken
	}

	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, ErrInvalidToken
	}

	var payload devTokenPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return Principal{}, ErrInvalidToken
	}

	if payload.Subject == "" || payload.Email == "" || payload.ExpiresAt <= a.now().Unix() {
		return Principal{}, ErrInvalidToken
	}

	name := strings.TrimSpace(payload.DisplayName)
	if name == "" {
		name = payload.Email
	}

	return Principal{
		Subject:     payload.Subject,
		Email:       strings.ToLower(strings.TrimSpace(payload.Email)),
		DisplayName: name,
		AuthMethod:  "local_dev",
	}, nil
}

func (a *LocalDevAuthenticator) sign(encodedPayload string) string {
	mac := hmac.New(sha256.New, a.secret)
	_, _ = mac.Write([]byte(devTokenPrefix + "." + encodedPayload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
