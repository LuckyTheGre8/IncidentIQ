-- +goose Up
CREATE INDEX IF NOT EXISTS idx_incidents_org_opened_desc
    ON incidents (organization_id, opened_at DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_org_service_opened
    ON incidents (organization_id, service_id, opened_at DESC)
    WHERE service_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_incidents_org_active_opened
    ON incidents (organization_id, opened_at DESC)
    WHERE status IN ('open', 'acknowledged', 'investigating');

CREATE INDEX IF NOT EXISTS idx_alert_events_org_ingested_desc
    ON alert_events (organization_id, ingested_at DESC);

CREATE INDEX IF NOT EXISTS idx_jobs_org_status_created
    ON jobs (organization_id, status, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_jobs_org_status_created;
DROP INDEX IF EXISTS idx_alert_events_org_ingested_desc;
DROP INDEX IF EXISTS idx_incidents_org_active_opened;
DROP INDEX IF EXISTS idx_incidents_org_service_opened;
DROP INDEX IF EXISTS idx_incidents_org_opened_desc;
