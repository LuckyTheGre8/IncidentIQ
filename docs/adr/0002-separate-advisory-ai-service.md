# ADR-0002: Separate Advisory-Only Python AI Investigation Service

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

IncidentIQ provides AI-assisted root-cause hypotheses and postmortem drafts. AI workloads have different runtime dependencies (FastAPI, Pydantic schema validation, LLM client libraries, evaluation harnesses) and distinct security risks (prompt injection from untrusted logs/runbooks, token budgets, provider timeouts, and hallucinated actions).

## Decision

Run the AI engine as a **separate Python + FastAPI service** (`ai-engine/`) that:
1. Operates in an **advisory-only, read-only** capacity.
2. Receives a bounded, secret-redacted evidence package from the Go control plane.
3. Returns a strictly schema-validated JSON response containing hypotheses, supporting/contradicting evidence IDs, explicit uncertainty bands, and human-reviewable next steps.
4. Supports a configurable OpenAI-compatible local endpoint (LM Studio by default) and a deterministic mock provider for tests.

## Alternatives Considered

1. **Embed LLM calls directly inside the Go control plane:** Rejected. Mixes Python AI/evaluation tooling with Go control-plane reliability and blurs the security boundary around untrusted prompt inputs.
2. **Grant the AI service direct access to databases/Prometheus/shell:** Rejected. Violates least privilege and creates severe prompt-injection and autonomous-remediation risks.

## Consequences

- **Positive:** Clear trust boundary; independent scaling and testing; deterministic mock mode; IncidentIQ remains fully usable for core incident management when the AI service or local model is unavailable.
- **Negative:** Adds one extra container/process and an HTTP contract to version and test.
- **Mitigation:** Define versioned JSON schemas and contract tests between `backend/` and `ai-engine/`.
