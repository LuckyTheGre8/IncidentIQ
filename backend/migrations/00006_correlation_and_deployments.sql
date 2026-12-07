-- +goose Up
CREATE TABLE deployments (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    service_id UUID NOT NULL,
    environment TEXT NOT NULL,
    change_type TEXT NOT NULL DEFAULT 'deployment',
    version TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'api',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    deployed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT deployments_env_chk CHECK (environment IN ('production', 'staging', 'development', 'demo')),
    CONSTRAINT deployments_change_type_chk CHECK (change_type IN ('deployment', 'config_change', 'feature_flag', 'rollback')),
    CONSTRAINT deployments_version_nonempty_chk CHECK (length(trim(version)) > 0),
    CONSTRAINT deployments_metadata_obj_chk CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT deployments_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT deployments_org_id_uniq UNIQUE (organization_id, id)
);

CREATE INDEX idx_deployments_org_service_deployed
    ON deployments (organization_id, service_id, deployed_at DESC);

CREATE INDEX idx_deployments_org_deployed
    ON deployments (organization_id, deployed_at DESC);

CREATE TABLE incident_correlations (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    correlation_key TEXT NOT NULL,
    correlation_type TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    provenance TEXT NOT NULL DEFAULT '',
    confidence_label TEXT NOT NULL,
    is_causal_proof BOOLEAN NOT NULL DEFAULT FALSE,
    related_service_id UUID,
    related_incident_id UUID,
    deployment_id UUID,
    score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    evidence_window_start TIMESTAMPTZ,
    evidence_window_end TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incident_correlations_key_nonempty_chk CHECK (length(trim(correlation_key)) > 0),
    CONSTRAINT incident_correlations_type_chk CHECK (correlation_type IN ('alert_group', 'topology_dependency', 'deployment_proximity', 'config_change_proximity')),
    CONSTRAINT incident_correlations_rule_nonempty_chk CHECK (length(trim(rule_name)) > 0),
    CONSTRAINT incident_correlations_reason_nonempty_chk CHECK (length(trim(reason)) > 0),
    CONSTRAINT incident_correlations_confidence_chk CHECK (confidence_label IN ('confirmed_link', 'correlated_heuristic', 'hypothesis_only')),
    CONSTRAINT incident_correlations_not_causal_chk CHECK (is_causal_proof = FALSE),
    CONSTRAINT incident_correlations_metadata_obj_chk CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT incident_correlations_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT incident_correlations_rel_service_fk FOREIGN KEY (organization_id, related_service_id)
        REFERENCES services(organization_id, id) ON DELETE SET NULL,
    CONSTRAINT incident_correlations_rel_incident_fk FOREIGN KEY (organization_id, related_incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT incident_correlations_deployment_fk FOREIGN KEY (organization_id, deployment_id)
        REFERENCES deployments(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT incident_correlations_org_inc_key_uniq UNIQUE (organization_id, incident_id, correlation_key)
);

CREATE INDEX idx_incident_correlations_org_inc
    ON incident_correlations (organization_id, incident_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS incident_correlations;
DROP TABLE IF EXISTS deployments;
