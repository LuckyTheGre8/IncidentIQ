-- +goose Up
CREATE TABLE IF NOT EXISTS slo_definitions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    service_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    sli_type TEXT NOT NULL CHECK (sli_type IN ('availability', 'latency_p99', 'incident_free_time')),
    target_percent NUMERIC(6,3) NOT NULL CHECK (target_percent > 0 AND target_percent <= 100),
    window_days INTEGER NOT NULL CHECK (window_days >= 1 AND window_days <= 90),
    latency_threshold_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_threshold_ms >= 0),
    excluded_severities JSONB NOT NULL DEFAULT '["informational"]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT slo_def_org_svc_name_uniq UNIQUE (organization_id, service_id, name),
    CONSTRAINT slo_def_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_slo_definitions_org_service
    ON slo_definitions (organization_id, service_id);

-- +goose Down
DROP TABLE IF EXISTS slo_definitions;
