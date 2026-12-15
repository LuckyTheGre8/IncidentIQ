-- +goose Up
CREATE TABLE IF NOT EXISTS retention_archive_batches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    category TEXT NOT NULL CHECK (category IN (
        'idempotency_records',
        'outbox_events',
        'completed_jobs',
        'notification_deliveries',
        'alert_events'
    )),
    dry_run BOOLEAN NOT NULL DEFAULT FALSE,
    cutoff_at TIMESTAMPTZ NOT NULL,
    records_affected INTEGER NOT NULL DEFAULT 0 CHECK (records_affected >= 0),
    protected_skipped INTEGER NOT NULL DEFAULT 0 CHECK (protected_skipped >= 0),
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_retention_archives_category_exec
    ON retention_archive_batches (category, executed_at DESC);

CREATE INDEX IF NOT EXISTS idx_outbox_published_at
    ON outbox_events (COALESCE(published_at, created_at) ASC)
    WHERE status = 'published';

CREATE INDEX IF NOT EXISTS idx_jobs_completed_at
    ON jobs (COALESCE(completed_at, updated_at) ASC)
    WHERE status = 'completed';

CREATE INDEX IF NOT EXISTS idx_notification_deliveries_sent_at
    ON notification_deliveries (COALESCE(sent_at, updated_at) ASC)
    WHERE status = 'sent';

-- +goose Down
DROP INDEX IF EXISTS idx_notification_deliveries_sent_at;
DROP INDEX IF EXISTS idx_jobs_completed_at;
DROP INDEX IF EXISTS idx_outbox_published_at;
DROP INDEX IF EXISTS idx_retention_archives_category_exec;
DROP TABLE IF EXISTS retention_archive_batches;
