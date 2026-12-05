package auth_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
)

type testOIDCProvider struct {
	server *httptest.Server
	priv   *rsa.PrivateKey
	kid    string
}

func newTestOIDCProvider(t *testing.T) *testOIDCProvider {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	p := &testOIDCProvider{priv: priv, kid: "test-key-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.server.URL,
			"jwks_uri":                              p.server.URL + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": p.kid,
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				},
			},
		})
	})

	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *testOIDCProvider) signIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": p.kid,
	})
	claimsJSON, _ := json.Marshal(claims)

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAuthenticatorVerification(t *testing.T) {
	provider := newTestOIDCProvider(t)
	ctx := context.Background()

	authn, err := auth.NewOIDCAuthenticator(ctx, provider.server.URL, "incidentiq-api", provider.server.Client())
	if err != nil {
		t.Fatalf("NewOIDCAuthenticator: %v", err)
	}

	now := time.Now().UTC()
	validToken := provider.signIDToken(t, map[string]any{
		"iss":            provider.server.URL,
		"aud":            "incidentiq-api",
		"sub":            "oidc-user-123",
		"email":          "Responder@Example.com",
		"email_verified": true,
		"name":           "On-Call Responder",
		"iat":            now.Unix(),
		"exp":            now.Add(10 * time.Minute).Unix(),
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+validToken)
	principal, err := authn.Authenticate(ctx, req)
	if err != nil {
		t.Fatalf("expected valid OIDC token to succeed, got: %v", err)
	}
	if principal.Subject != "oidc-user-123" || principal.Email != "responder@example.com" || principal.AuthMethod != "oidc" {
		t.Fatalf("unexpected principal: %+v", principal)
	}

	badCases := []struct {
		name  string
		token string
	}{
		{"missing bearer", ""},
		{"expired token", provider.signIDToken(t, map[string]any{
			"iss": provider.server.URL, "aud": "incidentiq-api", "sub": "u1", "email": "u1@example.com",
			"email_verified": true, "exp": now.Add(-1 * time.Minute).Unix(),
		})},
		{"wrong audience", provider.signIDToken(t, map[string]any{
			"iss": provider.server.URL, "aud": "other-client", "sub": "u1", "email": "u1@example.com",
			"email_verified": true, "exp": now.Add(5 * time.Minute).Unix(),
		})},
		{"unverified email", provider.signIDToken(t, map[string]any{
			"iss": provider.server.URL, "aud": "incidentiq-api", "sub": "u1", "email": "u1@example.com",
			"email_verified": false, "exp": now.Add(5 * time.Minute).Unix(),
		})},
		{"tampered token", validToken + "tamper"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if _, err := authn.Authenticate(ctx, r); err == nil {
				t.Fatalf("expected %s to fail", tc.name)
			}
		})
	}
}
