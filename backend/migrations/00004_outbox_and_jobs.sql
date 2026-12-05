-- +goose Up
CREATE TABLE idempotency_records (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_status INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT idempotency_scope_nonempty_chk CHECK (length(trim(scope)) > 0),
    CONSTRAINT idempotency_key_nonempty_chk CHECK (length(trim(idempotency_key)) > 0),
    CONSTRAINT idempotency_org_scope_key_uniq UNIQUE (organization_id, scope, idempotency_key)
);

CREATE INDEX idx_idempotency_expires_at
    ON idempotency_records (expires_at);

CREATE TABLE outbox_events (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    aggregate_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at TIMESTAMPTZ,
    CONSTRAINT outbox_aggregate_type_nonempty_chk CHECK (length(trim(aggregate_type)) > 0),
    CONSTRAINT outbox_event_type_nonempty_chk CHECK (length(trim(event_type)) > 0),
    CONSTRAINT outbox_payload_obj_chk CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT outbox_status_chk CHECK (status IN ('pending', 'published', 'failed'))
);

CREATE INDEX idx_outbox_pending_created
    ON outbox_events (created_at ASC)
    WHERE status = 'pending';

CREATE TABLE jobs (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    job_type TEXT NOT NULL,
    dedup_key TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    run_after TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    leased_by TEXT,
    leased_until TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT jobs_type_nonempty_chk CHECK (length(trim(job_type)) > 0),
    CONSTRAINT jobs_payload_obj_chk CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT jobs_status_chk CHECK (status IN ('pending', 'leased', 'completed', 'dead_letter')),
    CONSTRAINT jobs_attempts_nonneg_chk CHECK (attempts >= 0),
    CONSTRAINT jobs_max_attempts_pos_chk CHECK (max_attempts >= 1)
);

CREATE UNIQUE INDEX uniq_jobs_active_dedup
    ON jobs (organization_id, job_type, dedup_key)
    WHERE dedup_key IS NOT NULL AND status IN ('pending', 'leased');

CREATE INDEX idx_jobs_claimable
    ON jobs (run_after ASC, created_at ASC)
    WHERE status IN ('pending', 'leased');

-- +goose Down
DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS outbox_events;
DROP TABLE IF EXISTS idempotency_records;
