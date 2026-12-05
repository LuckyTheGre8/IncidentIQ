package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
)

func TestLocalDevAuthenticatorGuardrails(t *testing.T) {
	if _, err := auth.NewLocalDevAuthenticator(config.EnvProduction, true, "very-long-dev-secret-123456"); err == nil {
		t.Fatal("expected NewLocalDevAuthenticator to refuse production env")
	}
	if _, err := auth.NewLocalDevAuthenticator(config.EnvDevelopment, false, "very-long-dev-secret-123456"); err == nil {
		t.Fatal("expected NewLocalDevAuthenticator to refuse disabled mode")
	}
	if _, err := auth.NewLocalDevAuthenticator(config.EnvDevelopment, true, "short"); err == nil {
		t.Fatal("expected NewLocalDevAuthenticator to reject short secret")
	}

	if _, err := auth.NewAuthenticatorFromConfig(context.Background(), config.Config{
		Env:                 config.EnvProduction,
		LocalDevAuthEnabled: true,
		LocalDevAuthSecret:  "very-long-dev-secret-123456",
	}, nil); err == nil {
		t.Fatal("expected NewAuthenticatorFromConfig to fail closed in production with local dev auth enabled")
	}
}

func TestLocalDevTokenRoundTrip(t *testing.T) {
	authn, err := auth.NewLocalDevAuthenticator(config.EnvDevelopment, true, "local-dev-auth-signing-secret-1234")
	if err != nil {
		t.Fatalf("NewLocalDevAuthenticator: %v", err)
	}

	token, err := authn.IssueToken("dev-sub-1", "DevUser@Example.com", "Dev User", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)

	p, err := authn.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.Subject != "dev-sub-1" || p.Email != "devuser@example.com" || p.AuthMethod != "local_dev" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	tamperedReq := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	tamperedReq.Header.Set("Authorization", "Bearer "+token+"x")
	if _, err := authn.Authenticate(context.Background(), tamperedReq); err == nil {
		t.Fatal("expected tampered local dev token to fail")
	}

	otherAuthn, _ := auth.NewLocalDevAuthenticator(config.EnvDevelopment, true, "another-signing-secret-567890")
	if _, err := otherAuthn.Authenticate(context.Background(), req); err == nil {
		t.Fatal("expected token signed with wrong secret to fail")
	}
}
