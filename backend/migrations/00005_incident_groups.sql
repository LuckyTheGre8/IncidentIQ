-- +goose Up
CREATE TABLE incident_groups (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL,
    grouping_rule TEXT NOT NULL,
    incident_id UUID NOT NULL,
    service_id UUID,
    window_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incident_groups_key_nonempty_chk CHECK (length(trim(group_key)) > 0),
    CONSTRAINT incident_groups_rule_nonempty_chk CHECK (length(trim(grouping_rule)) > 0),
    CONSTRAINT incident_groups_org_key_uniq UNIQUE (organization_id, group_key),
    CONSTRAINT incident_groups_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT incident_groups_service_fk FOREIGN KEY (organization_id, service_id)
        REFERENCES services(organization_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_incident_groups_org_incident
    ON incident_groups (organization_id, incident_id);

-- +goose Down
DROP TABLE IF EXISTS incident_groups;
