package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func main() {
	logger := logging.New("info", os.Getenv("INCIDENTIQ_ENV"), os.Stderr)

	if len(os.Args) < 2 {
		logger.Error("missing command: expected one of up, down, down-all, status")
		os.Exit(2)
	}

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}
	if cfg.DatabaseURL == "" {
		logger.Error("DATABASE_URL is required to run migrations")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := database.OpenPool(ctx, cfg.DatabaseURL.Value(), database.DefaultPoolOptions())
	if err != nil {
		logger.Error("failed to connect to database", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer pool.Close()

	switch os.Args[1] {
	case "up":
		if err := database.MigrateUp(ctx, pool); err != nil {
			logger.Error("migration up failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("migrations applied successfully")
	case "down":
		if err := database.MigrateDown(ctx, pool); err != nil {
			logger.Error("migration down failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("rolled back one migration")
	case "down-all":
		if err := database.MigrateDownTo(ctx, pool, 0); err != nil {
			logger.Error("migration down-all failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("rolled back all migrations")
	case "status":
		statuses, err := database.MigrationStatus(ctx, pool)
		if err != nil {
			logger.Error("migration status failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		for _, st := range statuses {
			fmt.Printf("%05d %-45s %s\n", st.Version, st.Source, st.State)
		}
	default:
		logger.Error("unknown command", slog.String("command", os.Args[1]))
		os.Exit(2)
	}
}
