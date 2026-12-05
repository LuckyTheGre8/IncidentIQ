-- +goose Up
-- Verify database connectivity and bootstrap goose_db_version tracking.
SELECT 1;

-- +goose Down
SELECT 1;
