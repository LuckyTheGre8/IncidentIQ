-- +goose Up
CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT organizations_slug_format_chk CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
    CONSTRAINT organizations_name_nonempty_chk CHECK (length(trim(name)) > 0),
    CONSTRAINT organizations_status_chk CHECK (status IN ('active', 'suspended'))
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    oidc_subject TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT users_email_format_chk CHECK (email = lower(trim(email)) AND length(email) > 3),
    CONSTRAINT users_display_name_nonempty_chk CHECK (length(trim(display_name)) > 0),
    CONSTRAINT users_status_chk CHECK (status IN ('active', 'disabled'))
);

CREATE TABLE organization_memberships (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT organization_memberships_role_chk CHECK (role IN ('owner', 'admin', 'responder', 'viewer')),
    CONSTRAINT organization_memberships_status_chk CHECK (status IN ('active', 'invited', 'suspended')),
    CONSTRAINT organization_memberships_org_user_uniq UNIQUE (organization_id, user_id)
);

CREATE INDEX idx_org_memberships_user_org
    ON organization_memberships (user_id, organization_id);

CREATE TABLE services (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    environment TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'standard',
    owner_team TEXT NOT NULL DEFAULT '',
    runbook_url TEXT NOT NULL DEFAULT '',
    tags JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT services_slug_format_chk CHECK (slug ~ '^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$'),
    CONSTRAINT services_name_nonempty_chk CHECK (length(trim(name)) > 0),
    CONSTRAINT services_environment_chk CHECK (environment IN ('production', 'staging', 'development', 'demo')),
    CONSTRAINT services_tier_chk CHECK (tier IN ('critical', 'high', 'standard', 'low')),
    CONSTRAINT services_tags_obj_chk CHECK (jsonb_typeof(tags) = 'object'),
    CONSTRAINT services_org_slug_env_uniq UNIQUE (organization_id, slug, environment),
    CONSTRAINT services_org_id_uniq UNIQUE (organization_id, id)
);

CREATE INDEX idx_services_org_env
    ON services (organization_id, environment, slug);

CREATE TABLE service_dependencies (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source_service_id UUID NOT NULL,
    target_service_id UUID NOT NULL,
    environment TEXT NOT NULL,
    provenance TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT service_dependencies_env_chk CHECK (environment IN ('production', 'staging', 'development', 'demo')),
    CONSTRAINT service_dependencies_provenance_chk CHECK (provenance IN ('declared', 'observed')),
    CONSTRAINT service_dependencies_no_self_chk CHECK (source_service_id <> target_service_id),
    CONSTRAINT service_dependencies_source_fk FOREIGN KEY (organization_id, source_service_id)
        REFERENCES services(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT service_dependencies_target_fk FOREIGN KEY (organization_id, target_service_id)
        REFERENCES services(organization_id, id) ON DELETE CASCADE,
    CONSTRAINT service_dependencies_edge_uniq UNIQUE (organization_id, source_service_id, target_service_id, environment, provenance)
);

CREATE INDEX idx_service_dependencies_org_source
    ON service_dependencies (organization_id, source_service_id);

-- +goose Down
DROP TABLE IF EXISTS service_dependencies;
DROP TABLE IF EXISTS services;
DROP TABLE IF EXISTS organization_memberships;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS organizations;
