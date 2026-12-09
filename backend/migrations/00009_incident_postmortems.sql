-- +goose Up
CREATE TABLE IF NOT EXISTS incident_postmortems (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'reviewed')),
    advisory_only BOOLEAN NOT NULL DEFAULT TRUE,
    human_review_required BOOLEAN NOT NULL DEFAULT TRUE,
    schema_version TEXT NOT NULL DEFAULT 'v1',
    title TEXT NOT NULL,
    impact_summary TEXT NOT NULL DEFAULT '',
    confirmed_facts JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline_summary JSONB NOT NULL DEFAULT '[]'::jsonb,
    hypotheses_and_uncertainty JSONB NOT NULL DEFAULT '[]'::jsonb,
    action_items JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,
    markdown_draft TEXT NOT NULL DEFAULT '',
    requested_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_postmortems_org_inc_created
    ON incident_postmortems (organization_id, incident_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS incident_postmortems;
