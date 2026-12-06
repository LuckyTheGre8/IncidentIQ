package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		bootstrapLog := logging.New("error", "", os.Stderr)
		bootstrapLog.Error("invalid configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := logging.New(cfg.LogLevel, cfg.Env, os.Stdout)
	if cfg.DatabaseURL == "" {
		logger.Error("DATABASE_URL is required for incidentiq-worker")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := database.OpenPool(ctx, cfg.DatabaseURL.Value(), database.DefaultPoolOptions())
	if err != nil {
		logger.Error("failed to initialize postgresql pool", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer pool.Close()

	alertsRepo := alerts.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, nil, logger)

	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{
		BatchSize:      20,
		PollInterval:   500 * time.Millisecond,
		LeaseDuration:  30 * time.Second,
		JobTimeout:     15 * time.Second,
		RetryBaseDelay: time.Second,
		RetryMaxDelay:  60 * time.Second,
		RetryJitter:    0.2,
	}, logger)
	worker.RegisterHandler(alerts.JobTypeProcessAlertEvent, processor.ProcessJob)
	worker.SetDeadLetterHook(processor.HandleDeadLetter)

	logger.Info("starting incidentiq-worker", slog.Any("config", cfg))
	if err := worker.Run(ctx); err != nil {
		logger.Error("worker exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
