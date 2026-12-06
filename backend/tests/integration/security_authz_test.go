//go:build integration

package integration_test

import (
	"bytes"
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
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func doAuthRequest(t *testing.T, client *http.Client, method, url, token, orgID string, body any) *http.Response {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if orgID != "" {
		req.Header.Set(auth.HeaderOrganizationID, orgID)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, url, err)
	}
	return resp
}

func TestSecurityAuthzTenantIsolationAndSecretLeakage(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)

	orgA, err := orgsRepo.CreateOrganization(ctx, "sec-org-a", "Security Org A")
	if err != nil {
		t.Fatalf("create orgA: %v", err)
	}
	orgB, err := orgsRepo.CreateOrganization(ctx, "sec-org-b", "Security Org B")
	if err != nil {
		t.Fatalf("create orgB: %v", err)
	}

	ownerA, err := orgsRepo.CreateUser(ctx, "ownera@example.com", "Owner A", nil)
	if err != nil {
		t.Fatalf("create ownerA: %v", err)
	}
	responderA, err := orgsRepo.CreateUser(ctx, "respondera@example.com", "Responder A", nil)
	if err != nil {
		t.Fatalf("create responderA: %v", err)
	}
	viewerA, err := orgsRepo.CreateUser(ctx, "viewera@example.com", "Viewer A", nil)
	if err != nil {
		t.Fatalf("create viewerA: %v", err)
	}

	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, ownerA.ID, organizations.RoleOwner, "active"); err != nil {
		t.Fatalf("add ownerA membership: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, responderA.ID, organizations.RoleResponder, "active"); err != nil {
		t.Fatalf("add responderA membership: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, orgA.ID, viewerA.ID, organizations.RoleViewer, "active"); err != nil {
		t.Fatalf("add viewerA membership: %v", err)
	}

	devSecret := "local-dev-auth-signing-secret-integration"
	webhookSecret := "integration-webhook-secret-998877"
	cfg, err := config.LoadFromEnv(func(key string) string {
		switch key {
		case "INCIDENTIQ_ENV":
			return config.EnvTest
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return devSecret
		case "WEBHOOK_SHARED_SECRET":
			return webhookSecret
		case "WEBHOOK_MAX_BODY_BYTES":
			return "1024"
		case "WEBHOOK_RATE_LIMIT_RPS":
			return "1"
		case "WEBHOOK_RATE_LIMIT_BURST":
			return "2"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	var logBuf bytes.Buffer
	logger := logging.New("info", "test", &logBuf)
	authn, err := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	if err != nil {
		t.Fatalf("NewAuthenticatorFromConfig: %v", err)
	}
	devAuth := authn.(*auth.LocalDevAuthenticator)

	healthReg := health.NewRegistry(logger)
	handler := app.NewHandler(app.Dependencies{
		Config:        cfg,
		Logger:        logger,
		Health:        healthReg,
		Pool:          pool,
		Authenticator: authn,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	client := srv.Client()

	tokOwnerA, _ := devAuth.IssueToken("sub-owner-a", "ownera@example.com", "Owner A", time.Hour)
	tokRespA, _ := devAuth.IssueToken("sub-resp-a", "respondera@example.com", "Responder A", time.Hour)
	tokViewA, _ := devAuth.IssueToken("sub-view-a", "viewera@example.com", "Viewer A", time.Hour)

	// 1. Unauthenticated access must fail with 401.
	respUnauth := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/services", "", orgA.ID.String(), nil)
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request, got %d", respUnauth.StatusCode)
	}

	// 2. /api/v1/me returns profile + memberships.
	respMe := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/me", tokOwnerA, "", nil)
	if respMe.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/me, got %d", respMe.StatusCode)
	}
	_ = respMe.Body.Close()

	// 3. Cross-tenant isolation: Owner A targeting Org B -> 403 + denied audit event in Org B.
	respCross := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/services", tokOwnerA, orgB.ID.String(), nil)
	_ = respCross.Body.Close()
	if respCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant access to Org B, got %d", respCross.StatusCode)
	}

	orgBAudits, err := auditRepo.ListByOrganization(ctx, orgB.ID, 10, 0)
	if err != nil || len(orgBAudits) == 0 || orgBAudits[0].Outcome != "denied" {
		t.Fatalf("expected denied audit event recorded for Org B, got %+v err=%v", orgBAudits, err)
	}

	// 4. Role matrix over HTTP + Postgres.
	// Viewer: read allowed, incident write denied, service write denied, audit read denied.
	if r := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/services", tokViewA, orgA.ID.String(), nil); r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		t.Fatalf("viewer GET services expected 200, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents", tokViewA, orgA.ID.String(), map[string]string{"title": "t", "severity": "high"}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer POST incidents expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/audit", tokViewA, orgA.ID.String(), nil); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer GET audit expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Responder: incident write allowed, service write denied, audit read denied.
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/incidents", tokRespA, orgA.ID.String(), map[string]string{"title": "Latency spike", "severity": "high"}); r.StatusCode != http.StatusCreated {
		_ = r.Body.Close()
		t.Fatalf("responder POST incidents expected 201, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services", tokRespA, orgA.ID.String(), map[string]string{"slug": "pay", "name": "Pay", "environment": "production"}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST services expected 403, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Owner: service write allowed and audit read allowed.
	if r := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/services", tokOwnerA, orgA.ID.String(), map[string]string{"slug": "pay", "name": "Pay", "environment": "production"}); r.StatusCode != http.StatusCreated {
		_ = r.Body.Close()
		t.Fatalf("owner POST services expected 201, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
	if r := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/audit", tokOwnerA, orgA.ID.String(), nil); r.StatusCode != http.StatusOK {
		_ = r.Body.Close()
		t.Fatalf("owner GET audit expected 200, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// 5. Webhook secret handling, burst rate limiting, and zero secret leakage in logs.
	validWebhookBody := map[string]any{
		"version": "4",
		"status":  "firing",
		"alerts": []map[string]any{{
			"status":   "firing",
			"labels":   map[string]string{"alertname": "HighErrorRate", "severity": "critical"},
			"startsAt": "2026-12-05T17:00:00Z",
		}},
	}

	whBad := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/webhooks/alertmanager", "wrong-secret", orgA.ID.String(), validWebhookBody)
	_ = whBad.Body.Close()
	if whBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong webhook secret, got %d", whBad.StatusCode)
	}

	whOK := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, orgA.ID.String(), validWebhookBody)
	_ = whOK.Body.Close()
	if whOK.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on valid webhook secret, got %d", whOK.StatusCode)
	}

	// Burst=2 already consumed by whBad + whOK; 3rd immediate webhook hits 429.
	whLimited := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/webhooks/alertmanager", webhookSecret, orgA.ID.String(), validWebhookBody)
	_ = whLimited.Body.Close()
	if whLimited.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on webhook rate limit exceeded, got %d", whLimited.StatusCode)
	}

	logs := logBuf.String()
	for _, secret := range []string{devSecret, webhookSecret, tokOwnerA, "wrong-secret"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sensitive value %q leaked into server logs: %s", secret, logs)
		}
	}
}

func TestOIDCAuthenticatorIntegrationWithPostgres(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	var oidcSrv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   oidcSrv.URL,
			"jwks_uri": oidcSrv.URL + "/jwks.json",
		})
	})
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}},
		})
	})
	oidcSrv = httptest.NewServer(mux)
	defer oidcSrv.Close()

	orgsRepo := organizations.NewRepository(pool)
	org, err := orgsRepo.CreateOrganization(ctx, "oidc-org", "OIDC Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	sub := "oidc-sub-999"
	user, err := orgsRepo.CreateUser(ctx, "oidc-admin@example.com", "OIDC Admin", &sub)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := orgsRepo.AddMembership(ctx, org.ID, user.ID, organizations.RoleAdmin, "active"); err != nil {
		t.Fatalf("add membership: %v", err)
	}

	oidcAuth, err := auth.NewOIDCAuthenticator(ctx, oidcSrv.URL, "incidentiq-api", oidcSrv.Client())
	if err != nil {
		t.Fatalf("NewOIDCAuthenticator: %v", err)
	}

	cfg, _ := config.LoadFromEnv(func(k string) string {
		if k == "INCIDENTIQ_ENV" {
			return config.EnvTest
		}
		return ""
	})
	handler := app.NewHandler(app.Dependencies{
		Config:        cfg,
		Logger:        logging.New("info", "test", &bytes.Buffer{}),
		Health:        health.NewRegistry(nil),
		Pool:          pool,
		Authenticator: oidcAuth,
	})
	apiSrv := httptest.NewServer(handler)
	defer apiSrv.Close()

	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	clm, _ := json.Marshal(map[string]any{
		"iss": oidcSrv.URL, "aud": "incidentiq-api", "sub": sub,
		"email": "oidc-admin@example.com", "email_verified": true,
		"exp": time.Now().UTC().Add(10 * time.Minute).Unix(),
	})
	inp := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(clm)
	dig := sha256.Sum256([]byte(inp))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, dig[:])
	token := inp + "." + base64.RawURLEncoding.EncodeToString(sig)

	resp := doAuthRequest(t, apiSrv.Client(), http.MethodGet, apiSrv.URL+"/api/v1/audit", token, org.ID.String(), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for OIDC admin accessing /api/v1/audit, got %d", resp.StatusCode)
	}
}
