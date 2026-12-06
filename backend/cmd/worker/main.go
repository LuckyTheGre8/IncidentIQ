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
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

type alertIncidentBridge struct {
	grouping *incidents.GroupingService
}

func (b alertIncidentBridge) HandleProcessedAlertEvent(ctx context.Context, ev alerts.AlertEvent) error {
	_, err := b.grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
		AlertEventID:    ev.ID,
		OrganizationID:  ev.OrganizationID,
		ServiceID:       ev.ServiceID,
		Fingerprint:     ev.Fingerprint,
		Status:          ev.Status,
		Severity:        ev.Severity,
		Title:           ev.Title,
		Labels:          ev.Labels,
		Annotations:     ev.Annotations,
		SourceTimestamp: ev.SourceTimestamp,
	})
	return err
}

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
	incidentsRepo := incidents.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	groupingSvc := incidents.NewGroupingService(pool, incidentsRepo, auditRepo, incidents.DefaultGroupingConfig(), logger)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertIncidentBridge{grouping: groupingSvc}, logger)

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
