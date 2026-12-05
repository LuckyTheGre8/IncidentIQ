# Authentication, Authorization, and Security Baseline

> Authoritative specification: [AGENTS.md](../../AGENTS.md)

## 1. Production OIDC Setup

In `INCIDENTIQ_ENV=production`, IncidentIQ **requires** OpenID Connect (OIDC) Bearer ID token verification and fails closed at startup if any of the following are missing or insecure:

- `OIDC_ISSUER_URL`: Must be an `https://` URL exposing `/.well-known/openid-configuration` and JWKS (e.g., Keycloak, Okta, Auth0, Dex).
- `OIDC_AUDIENCE`: Expected `aud` / client ID for IncidentIQ API tokens.
- `LOCAL_DEV_AUTH_ENABLED`: Must be `false`. Startup fails immediately if enabled in production.

Incoming `Authorization: Bearer <id_token>` headers are verified using `coreos/go-oidc/v3` against the provider's JWKS, validating signature, issuer, audience, expiration, `sub`, and `email_verified` (rejecting tokens with `email_verified: false`).

---

## 2. Development-Only Local Auth Mode

For local development without running an external OIDC IdP, set:

```sh
INCIDENTIQ_ENV=development
LOCAL_DEV_AUTH_ENABLED=true
LOCAL_DEV_AUTH_SECRET=local-dev-auth-signing-secret-change-me
```

`LocalDevAuthenticator` signs and verifies short-lived HMAC-SHA256 bearer tokens (`iqdev.<payload>.<sig>`). Both `config.Validate()` and `auth.NewLocalDevAuthenticator()` explicitly refuse to initialize in `production`.

---

## 3. Role-Based Access Control (RBAC) & Tenancy

Every tenant-scoped endpoint resolves the caller's user record and checks active organization membership in PostgreSQL (`organization_memberships`). A client-supplied `X-Organization-ID` header is **never** trusted without verifying an active membership row for that exact user and organization.

| Role | Read (`services`, `incidents`, `alerts`) | Incident Actions (`create`, `ack`, `resolve`) | Service/Catalog Writes | Member, Integration & Audit Access |
|---|---|---|---|---|
| `viewer` | Yes | No | No | No |
| `responder` | Yes | Yes | No | No |
| `admin` | Yes | Yes | Yes | Yes |
| `owner` | Yes | Yes | Yes | Yes |

Denied cross-tenant and insufficient-role attempts return `403 Forbidden` and are recorded in `audit_events` (`outcome = 'denied'`).

---

## 4. Webhook Authentication, Redaction & Rate Limits

- **Alertmanager Webhook (`POST /api/v1/webhooks/alertmanager`):**
  - Verifies shared secret in constant time (`Authorization: Bearer <WEBHOOK_SHARED_SECRET>`) or HMAC-SHA256 signature (`X-IncidentIQ-Signature: sha256=<hex>` + `X-IncidentIQ-Timestamp` within a 5-minute replay window).
  - Enforces `Content-Type: application/json` (`415`) and `WEBHOOK_MAX_BODY_BYTES` (`413`).
  - Secrets are stored only as SHA-256 hashes (`alert_sources.secret_hash`) and are never logged or returned in API responses.
- **Rate Limits:**
  - General API limiter (`RATE_LIMIT_RPS`, `RATE_LIMIT_BURST`) and dedicated webhook limiter (`WEBHOOK_RATE_LIMIT_RPS`, `WEBHOOK_RATE_LIMIT_BURST`) return `429 Too Many Requests` with `Retry-After`.
