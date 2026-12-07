-- +goose Up
CREATE TABLE IF NOT EXISTS incident_investigations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('completed', 'unavailable', 'failed')),
    advisory_only BOOLEAN NOT NULL DEFAULT TRUE,
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT 'v1',
    schema_version TEXT NOT NULL DEFAULT 'v1',
    confidence_band TEXT NOT NULL DEFAULT 'low',
    summary TEXT NOT NULL DEFAULT '',
    report JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT NOT NULL DEFAULT '',
    evidence_count INTEGER NOT NULL DEFAULT 0,
    package_truncated BOOLEAN NOT NULL DEFAULT FALSE,
    requested_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_investigations_org_inc_created
    ON incident_investigations (organization_id, incident_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS incident_investigations;
