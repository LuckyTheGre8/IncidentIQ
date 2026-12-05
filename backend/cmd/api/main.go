package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		bootstrapLog := logging.New("error", "", os.Stderr)
		bootstrapLog.Error("invalid configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := logging.New(cfg.LogLevel, cfg.Env, os.Stdout)
	logger.Info("starting incidentiq-api", slog.Any("config", cfg))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	healthRegistry := health.NewRegistry(logger)

	var pool *pgxpool.Pool
	if cfg.DatabaseURL != "" {
		pool, err = database.OpenPool(ctx, cfg.DatabaseURL.Value(), database.DefaultPoolOptions())
		if err != nil {
			logger.Error("failed to initialize postgresql pool", slog.String("error", err.Error()))
			os.Exit(1)
		}
		defer pool.Close()
		healthRegistry.Register("postgres", database.HealthCheck(pool))
	}

	authn, err := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	if err != nil {
		logger.Error("failed to initialize authenticator", slog.String("error", err.Error()))
		os.Exit(1)
	}

	handler := app.NewHandler(app.Dependencies{
		Config:        cfg,
		Logger:        logger,
		Health:        healthRegistry,
		Pool:          pool,
		Authenticator: authn,
	})

	srv := httpserver.NewServer(cfg, handler, healthRegistry, logger)

	if err := srv.Run(ctx, nil); err != nil {
		logger.Error("server exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
