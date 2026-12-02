# Security Policy

## Supported Versions

IncidentIQ is currently in pre-`v1.0.0` active development on the `main` branch. Security fixes are applied to `main`.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

If you discover a security issue in IncidentIQ:

1. Use **GitHub Private Vulnerability Reporting** (Security Advisories) on the repository if enabled, or contact the repository maintainers privately.
2. Include a clear description of the issue, affected component(s), reproduction steps or proof of concept, and potential impact.
3. Allow maintainers time to investigate, patch, and coordinate disclosure before publicizing details.

## Security Boundaries & Design Principles

IncidentIQ enforces the following core security controls:

- **Tenant & Role Isolation:** Every tenant-scoped operation is authorized server-side (`owner`, `admin`, `responder`, `viewer`). Client-supplied tenant identifiers are never trusted without membership verification.
- **Webhook Protection:** Alertmanager webhooks require rotatable secret/signature authentication, strict content-type and payload size limits, and idempotent persistence.
- **Advisory-Only AI:** The Python AI service has no shell, filesystem, database, or infrastructure write access. Telemetry and runbooks are treated as untrusted data (prompt-injection risk), secrets are redacted before submission, and outputs are strictly schema-validated.
- **No Secrets in Git:** `.env`, tokens, credentials, and private logs must never be committed. Production startup must fail closed when required secrets are missing.
- **Isolated Failure Simulation:** Demo failure scenarios target only the isolated local demo network and must never target host or production infrastructure.
