-- +goose Up
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    service_id UUID REFERENCES services(id) ON DELETE CASCADE,
    environment TEXT NOT NULL DEFAULT '',
    match_labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    allow_critical_override BOOLEAN NOT NULL DEFAULT FALSE,
    allow_security_override BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT maint_window_bounds_chk CHECK (ends_at > starts_at),
    CONSTRAINT maint_window_org_name_uniq UNIQUE (organization_id, name)
);

CREATE TABLE IF NOT EXISTS alert_inhibition_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    source_match_labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    target_match_labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    equal_labels JSONB NOT NULL DEFAULT '[]'::jsonb,
    allow_critical_override BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT inhibition_rule_org_name_uniq UNIQUE (organization_id, name)
);

CREATE TABLE IF NOT EXISTS alert_suppressions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_event_id UUID NOT NULL,
    suppression_type TEXT NOT NULL CHECK (suppression_type IN ('maintenance_window', 'inhibition')),
    rule_id UUID NOT NULL,
    rule_name TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    suppressed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT alert_suppression_event_uniq UNIQUE (organization_id, alert_event_id),
    CONSTRAINT alert_suppression_alert_fk FOREIGN KEY (organization_id, alert_event_id)
        REFERENCES alert_events(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS incident_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    default_severity TEXT NOT NULL CHECK (default_severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    default_title_prefix TEXT NOT NULL DEFAULT '',
    checklist JSONB NOT NULL DEFAULT '[]'::jsonb,
    runbook_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incident_template_org_name_uniq UNIQUE (organization_id, name)
);

CREATE TABLE IF NOT EXISTS incident_action_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done', 'wont_do')),
    priority TEXT NOT NULL DEFAULT 'p2' CHECK (priority IN ('p1', 'p2', 'p3')),
    assignee_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    due_at TIMESTAMPTZ,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT action_item_incident_fk FOREIGN KEY (organization_id, incident_id)
        REFERENCES incidents(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_action_items_org_inc
    ON incident_action_items (organization_id, incident_id, created_at ASC);

-- +goose Down
DROP TABLE IF EXISTS incident_action_items;
DROP TABLE IF EXISTS incident_templates;
DROP TABLE IF EXISTS alert_suppressions;
DROP TABLE IF EXISTS alert_inhibition_rules;
DROP TABLE IF EXISTS maintenance_windows;
