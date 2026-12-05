-- +goose Up
CREATE TABLE alert_sources (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT alert_sources_name_nonempty_chk CHECK (length(trim(name)) > 0),
    CONSTRAINT alert_sources_kind_chk CHECK (kind IN ('alertmanager', 'prometheus', 'generic_webhook')),
    CONSTRAINT alert_sources_secret_nonempty_chk CHECK (length(trim(secret_hash)) > 0),
    CONSTRAINT alert_sources_status_chk CHECK (status IN ('active', 'disabled')),
    CONSTRAINT alert_sources_org_name_uniq UNIQUE (organization_id, name),
    CONSTRAINT alert_sources_org_id_uniq UNIQUE (organization_id, id)
);

CREATE TABLE alert_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_source_id UUID,
    service_id UUID,
    fingerprint TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    annotations JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_timestamp TIMESTAMPTZ NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT alert_events_fingerprint_nonempty_chk CHECK (length(trim(fingerprint)) > 0),
    CONSTRAINT alert_events_dedup_nonempty_chk CHECK (length(trim(dedup_key)) > 0),
    CONSTRAINT alert_events_status_chk CHECK (status IN ('firing', 'resolved')),
    CONSTRAINT alert_events_severity_chk CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    CONSTRAINT alert_events_title_nonempty_chk CHECK (length(trim(title)) > 0),
    CONSTRAINT alert_events_labels_obj_chk CHECK (jsonb_typeof(labels) = 'object'),
    CONSTRAINT alert_events_annotations_obj_chk CHECK (jsonb_typeof(annotations) = 'object'),
    CONSTRAINT alert_events_source_fk FOREIGN KEY (organization_id, alert_source_id)
        REFERENCES alert_sources(organization_id, id) ON DELETE SET NULL,
    CONSTRAINT alert_events_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE SET NULL,
    CONSTRAINT alert_events_org_dedup_uniq UNIQUE (organization_id, dedup_key),
    CONSTRAINT alert_events_org_id_uniq UNIQUE (organization_id, id)
);

CREATE INDEX idx_alert_events_org_fp_ts
    ON alert_events (organization_id, fingerprint, source_timestamp DESC);

CREATE TABLE incidents (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    service_id UUID,
    incident_number BIGINT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    severity TEXT NOT NULL,
    assignee_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acknowledged_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incidents_number_positive_chk CHECK (incident_number > 0),
    CONSTRAINT incidents_title_nonempty_chk CHECK (length(trim(title)) > 0),
    CONSTRAINT incidents_status_chk CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved', 'closed')),
    CONSTRAINT incidents_severity_chk CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    CONSTRAINT incidents_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE SET NULL,
    CONSTRAINT incidents_org_number_uniq UNIQUE (organization_id, incident_number),
    CONSTRAINT incidents_org_id_uniq UNIQUE (organization_id, id)
);

CREATE INDEX idx_incidents_org_status_sev_opened
    ON incidents (organization_id, status, severity, opened_at DESC);

CREATE TABLE incident_alerts (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    alert_event_id UUID NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, incident_id, alert_event_id),
    CONSTRAINT incident_alerts_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT incident_alerts_alert_fk FOREIGN KEY (organization_id, alert_event_id)
        REFERENCES alert_events(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE incident_timeline_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT timeline_actor_type_chk CHECK (actor_type IN ('user', 'system')),
    CONSTRAINT timeline_event_type_nonempty_chk CHECK (length(trim(event_type)) > 0),
    CONSTRAINT timeline_summary_nonempty_chk CHECK (length(trim(summary)) > 0),
    CONSTRAINT timeline_metadata_obj_chk CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT timeline_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_timeline_org_incident_created
    ON incident_timeline_events (organization_id, incident_id, created_at ASC);

CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_type TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT audit_actor_type_chk CHECK (actor_type IN ('user', 'system', 'webhook')),
    CONSTRAINT audit_action_nonempty_chk CHECK (length(trim(action)) > 0),
    CONSTRAINT audit_resource_type_nonempty_chk CHECK (length(trim(resource_type)) > 0),
    CONSTRAINT audit_resource_id_nonempty_chk CHECK (length(trim(resource_id)) > 0),
    CONSTRAINT audit_outcome_chk CHECK (outcome IN ('success', 'denied', 'failure')),
    CONSTRAINT audit_metadata_obj_chk CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE INDEX idx_audit_events_org_created
    ON audit_events (organization_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS incident_timeline_events;
DROP TABLE IF EXISTS incident_alerts;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS alert_events;
DROP TABLE IF EXISTS alert_sources;
