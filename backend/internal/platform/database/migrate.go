package database

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"

	"github.com/LuckyTheGre8/IncidentIQ/backend/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// MigrationInfo describes an available migration and its applied state.
type MigrationInfo struct {
	Version int64
	Source  string
	State   string
}

func newProvider(pool *pgxpool.Pool, fsys fs.FS) (*goose.Provider, *sql.DB, error) {
	if fsys == nil {
		fsys = migrations.FS
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, fsys)
	if err != nil {
		_ = sqlDB.Close()
		return nil, nil, fmt.Errorf("create goose provider: %w", err)
	}
	return provider, sqlDB, nil
}

// MigrateUp applies all pending SQL migrations against pool.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool) error {
	provider, sqlDB, err := newProvider(pool, migrations.FS)
	if err != nil {
		return err
	}
	defer func() { _ = sqlDB.Close() }()

	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}

// MigrateDown rolls back the most recently applied migration.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool) error {
	provider, sqlDB, err := newProvider(pool, migrations.FS)
	if err != nil {
		return err
	}
	defer func() { _ = sqlDB.Close() }()

	if _, err := provider.Down(ctx); err != nil {
		return fmt.Errorf("rollback migration: %w", err)
	}
	return nil
}

// MigrateDownTo rolls back migrations down to targetVersion (0 rolls back all).
func MigrateDownTo(ctx context.Context, pool *pgxpool.Pool, targetVersion int64) error {
	provider, sqlDB, err := newProvider(pool, migrations.FS)
	if err != nil {
		return err
	}
	defer func() { _ = sqlDB.Close() }()

	if _, err := provider.DownTo(ctx, targetVersion); err != nil {
		return fmt.Errorf("rollback migrations to %d: %w", targetVersion, err)
	}
	return nil
}

// MigrationStatus returns the status of every embedded SQL migration.
func MigrationStatus(ctx context.Context, pool *pgxpool.Pool) ([]MigrationInfo, error) {
	provider, sqlDB, err := newProvider(pool, migrations.FS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sqlDB.Close() }()

	statuses, err := provider.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("query migration status: %w", err)
	}

	out := make([]MigrationInfo, 0, len(statuses))
	for _, st := range statuses {
		out = append(out, MigrationInfo{
			Version: st.Source.Version,
			Source:  st.Source.Path,
			State:   string(st.State),
		})
	}
	return out, nil
}
