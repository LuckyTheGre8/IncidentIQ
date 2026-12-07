-- +goose Up
CREATE TABLE evidence_items (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    service_id UUID,
    evidence_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    query_summary TEXT NOT NULL,
    query_window_start TIMESTAMPTZ NOT NULL,
    query_window_end TIMESTAMPTZ NOT NULL,
    source_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    requested_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT evidence_items_evid_nonempty_chk CHECK (length(trim(evidence_id)) > 0),
    CONSTRAINT evidence_items_source_type_chk CHECK (source_type IN ('prometheus', 'loki', 'tempo')),
    CONSTRAINT evidence_items_query_nonempty_chk CHECK (length(trim(query_summary)) > 0),
    CONSTRAINT evidence_items_window_chk CHECK (query_window_end >= query_window_start),
    CONSTRAINT evidence_items_status_chk CHECK (status IN ('ok', 'partial', 'unavailable')),
    CONSTRAINT evidence_items_payload_obj_chk CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT evidence_items_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT evidence_items_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE SET NULL,
    CONSTRAINT evidence_items_org_inc_evid_uniq UNIQUE (organization_id, incident_id, evidence_id)
);

CREATE INDEX idx_evidence_items_org_inc
    ON evidence_items (organization_id, incident_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS evidence_items;
