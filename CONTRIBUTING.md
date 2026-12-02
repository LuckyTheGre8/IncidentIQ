# Contributing to IncidentIQ

Thank you for contributing to IncidentIQ. Please read [AGENTS.md](AGENTS.md) before making architectural or feature changes—it is the authoritative engineering specification for the project.

## Development Workflow

1. **Branching:** Keep `main` releasable. Create a short-lived branch from `main`:
   - `feat/<short-name>` for new features
   - `fix/<short-name>` for bug fixes
   - `docs/<short-name>` for documentation-only changes
   - `chore/<short-name>` for maintenance, tooling, and CI
2. **One logical increment per commit:** Keep diffs focused, reviewable, and verified before committing.
3. **Conventional Commits:** Use `<type>(<scope>): <imperative description>` (e.g., `feat(alerts): validate payloads and derive stable fingerprints`). Common types: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `security`, `ci`, `build`, `chore`.
4. **Architecture Decision Records (ADRs):** Record material design decisions, alternatives, and trade-offs in `docs/adr/`.

## Quality Standards

- **Correctness and security first:** Never bypass tenant isolation, RBAC checks, input validation, or secret redaction.
- **No secrets in Git:** Never commit `.env` files, API keys, tokens, private logs, or prompt dumps. Use `.env.example` with dummy values only.
- **No fabricated results:** Report only observed test outputs and real behavior.
- **Documentation & tests:** Update OpenAPI contracts, ADRs, and automated tests alongside code changes.

## Pull Request Checklist

Before requesting review, verify that:

- [ ] Changes align with [AGENTS.md](AGENTS.md) and any relevant ADRs.
- [ ] Formatting, linting, type checks, and relevant tests pass.
- [ ] No secrets, credentials, or generated build artifacts are included in the diff.
- [ ] Documentation is updated for user-facing or operational changes.
- [ ] Known limitations and risks are explicitly noted in the PR description.
