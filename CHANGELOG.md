# Changelog

All notable changes to IncidentIQ will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Master engineering specification and implementation roadmap in `AGENTS.md`.
- Initial repository foundation (`README.md`, `LICENSE`, `CHANGELOG.md`, architecture docs, ADRs, governance, and repo-hygiene workflow).
- Local developer environment foundation: `.editorconfig`, `.gitignore`, `.env.example`, `Makefile`, `scripts/dev.ps1`, `scripts/verify_hygiene.py`, `docker-compose.yml` (PostgreSQL 17 and optional Redis 7.4 with healthchecks and named volumes), and `docs/operations/local-development.md`.
- Go control-plane foundation (`backend/`): versioned `/api/v1` router, validated environment configuration with fail-closed production checks, structured JSON logging with secret redaction, request IDs and JSON error envelopes, distinct liveness (`/api/v1/health`) and readiness (`/api/v1/ready`) handlers, HTTP timeouts, graceful shutdown, unit/lifecycle tests, and `backend-ci.yml`.
