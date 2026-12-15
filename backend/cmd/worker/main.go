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
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/notifications"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ops"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
	"github.com/google/uuid"
)

type alertIncidentBridge struct {
	grouping   *incidents.GroupingService
	correlator *correlation.Correlator
	svcRepo    *services.Repository
	dispatcher *notifications.Dispatcher
	groupCfg   incidents.GroupingConfig
}

func (b alertIncidentBridge) HandleProcessedAlertEvent(ctx context.Context, ev alerts.AlertEvent) error {
	res, err := b.grouping.AssociateAlertSignal(ctx, incidents.AlertSignal{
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
	if err != nil {
		return err
	}
	if res.IncidentID != uuid.Nil && b.correlator != nil {
		var svc *services.Service
		if ev.ServiceID != nil && b.svcRepo != nil {
			if loaded, svcErr := b.svcRepo.GetServiceByID(ctx, ev.OrganizationID, *ev.ServiceID); svcErr == nil {
				svc = &loaded
			}
		}
		identity := correlation.NormalizeServiceIdentity(ev.Labels, svc)
		if _, corrErr := b.correlator.RecordAlertGroupFinding(
			ctx, ev.OrganizationID, res.IncidentID, b.groupCfg.Strategy, identity,
			ev.Fingerprint, b.groupCfg.DeduplicationWindow, ev.SourceTimestamp,
		); corrErr != nil {
			return corrErr
		}
		if _, topoErr := b.correlator.CorrelateAll(ctx, ev.OrganizationID, res.IncidentID); topoErr != nil {
			return topoErr
		}
		if b.dispatcher != nil {
			slug := ""
			if svc != nil {
				slug = svc.Slug
			}
			_, _ = b.dispatcher.EvaluateEscalationsForIncident(ctx, ev.OrganizationID, res.IncidentID, slug)
		}
	}
	return nil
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
	svcRepo := services.NewRepository(pool)
	depRepo := deployments.NewRepository(pool, svcRepo)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	topoBuilder := topology.NewBuilder(svcRepo)
	groupCfg := incidents.DefaultGroupingConfig()
	groupingSvc := incidents.NewGroupingService(pool, incidentsRepo, auditRepo, groupCfg, logger)
	correlator := correlation.NewCorrelator(pool, incidentsRepo, svcRepo, topoBuilder, correlation.NewDeploymentLookup(depRepo), logger)
	var secretBox *notifications.SecretBox
	if cfg.NotificationSecretKey.Value() != "" {
		if sb, sbErr := notifications.NewSecretBox(cfg.NotificationSecretKey.Value()); sbErr == nil {
			secretBox = sb
		}
	}
	notifRepo := notifications.NewRepository(pool, secretBox)
	emailAdapter := notifications.NewEmailAdapter(notifications.SMTPConfig{
		Host:     cfg.SMTPHost,
		Port:     cfg.SMTPPort,
		Username: cfg.SMTPUsername,
		Password: cfg.SMTPPassword.Value(),
		From:     cfg.SMTPFrom,
	}, nil)
	slackAdapter := notifications.NewSlackAdapter(10 * time.Second)
	webhookAdapter := notifications.NewSignedWebhookAdapter(10 * time.Second)
	notifDispatcher := notifications.NewDispatcher(pool, notifRepo, incidentsRepo, jobsRepo, auditRepo, logger, emailAdapter, slackAdapter, webhookAdapter)
	processor := alerts.NewOutboxProcessor(alertsRepo, jobsRepo, auditRepo, alertIncidentBridge{
		grouping:   groupingSvc,
		correlator: correlator,
		svcRepo:    svcRepo,
		dispatcher: notifDispatcher,
		groupCfg:   groupCfg,
	}, logger)
	processor.SetSuppressionService(alerts.NewSuppressionService(pool, auditRepo))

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
	worker.RegisterHandler(notifications.JobTypeDeliverNotification, notifDispatcher.ProcessJob)
	if retentionSvc, retErr := ops.NewRetentionService(pool, ops.DefaultRetentionPolicy(), logger); retErr == nil {
		worker.RegisterHandler(ops.JobTypeRetentionCleanup, retentionSvc.HandleRetentionJob)
	}
	worker.SetDeadLetterHook(func(ctx context.Context, job jobs.Job, reason string) {
		processor.HandleDeadLetter(ctx, job, reason)
		notifDispatcher.HandleDeadLetter(ctx, job, reason)
	})

	logger.Info("starting incidentiq-worker", slog.Any("config", cfg))
	if err := worker.Run(ctx); err != nil {
		logger.Error("worker exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
