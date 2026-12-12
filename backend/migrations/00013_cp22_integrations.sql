-- +goose Up
CREATE TABLE IF NOT EXISTS telemetry_connection_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    backend_type TEXT NOT NULL CHECK (backend_type IN ('prometheus', 'loki', 'tempo')),
    base_url TEXT NOT NULL,
    auth_type TEXT NOT NULL DEFAULT 'none' CHECK (auth_type IN ('none', 'bearer', 'basic_header')),
    secret_ciphertext TEXT NOT NULL DEFAULT '',
    secret_masked TEXT NOT NULL DEFAULT '',
    custom_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    timeout_ms INTEGER NOT NULL DEFAULT 5000 CHECK (timeout_ms BETWEEN 500 AND 30000),
    max_results INTEGER NOT NULL DEFAULT 50 CHECK (max_results BETWEEN 1 AND 200),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT telemetry_profile_org_name_uniq UNIQUE (organization_id, name),
    CONSTRAINT telemetry_profile_org_id_uniq UNIQUE (organization_id, id)
);

CREATE INDEX IF NOT EXISTS idx_telemetry_profiles_org_backend
    ON telemetry_connection_profiles (organization_id, backend_type, enabled, is_default);

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;

ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'slack_webhook', 'webhook'));

-- +goose Down
DELETE FROM notification_destinations WHERE channel = 'webhook';

ALTER TABLE notification_destinations
    DROP CONSTRAINT IF EXISTS notification_destinations_channel_check;

ALTER TABLE notification_destinations
    ADD CONSTRAINT notification_destinations_channel_check
    CHECK (channel IN ('email', 'slack_webhook'));

DROP TABLE IF EXISTS telemetry_connection_profiles;
