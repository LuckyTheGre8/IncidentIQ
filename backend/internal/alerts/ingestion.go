package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// OutboxAggregateAlertEvent identifies alert_event aggregates in outbox_events.
	OutboxAggregateAlertEvent = "alert_event"
	// OutboxEventAlertIngested identifies newly persisted alert events queued for correlation/processing.
	OutboxEventAlertIngested = "alert_event.ingested"
	// JobTypeProcessAlertEvent identifies durable worker jobs for processing persisted alert events.
	JobTypeProcessAlertEvent = "alert_event.process"

	defaultMaxPendingJobs = 5000
	defaultMaxBatchAlerts = maxAlertsPerWebhook
)

var (
	// ErrBackpressureActive indicates the pending worker queue reached the configured backlog ceiling.
	ErrBackpressureActive = errors.New("alert ingestion backpressure active: pending job queue limit exceeded")
	// ErrBatchLimitExceeded indicates an Alertmanager batch exceeded the configured max alerts limit.
	ErrBatchLimitExceeded = errors.New("webhook alert batch exceeds configured maximum size")
)

// IngestionMetricsSnapshot provides thread-safe counters for ingestion throughput and backpressure observability.
type IngestionMetricsSnapshot struct {
	RequestsTotal             int64 `json:"requests_total"`
	BatchesRejectedTotal      int64 `json:"batches_rejected_total"`
	BackpressureRejectedTotal int64 `json:"backpressure_rejected_total"`
	AcceptedEventsTotal       int64 `json:"accepted_events_total"`
	DeduplicatedEventsTotal   int64 `json:"deduplicated_events_total"`
	LastPendingBacklog        int64 `json:"last_pending_backlog"`
	LastBatchSize             int64 `json:"last_batch_size"`
	MaxPendingJobs            int   `json:"max_pending_jobs"`
	MaxBatchAlerts            int   `json:"max_batch_alerts"`
}

// IngestionService atomically validates, normalizes, deduplicates, and persists incoming alert events,
// along with transactional outbox events, durable worker jobs, and audit records.
type IngestionService struct {
	pool           *pgxpool.Pool
	alerts         *Repository
	services       *services.Repository
	jobs           *jobs.Repository
	audit          *audit.Repository
	logger         *slog.Logger
	maxPendingJobs int
	maxBatchAlerts int

	requestsTotal             atomic.Int64
	batchesRejectedTotal      atomic.Int64
	backpressureRejectedTotal atomic.Int64
	acceptedEventsTotal       atomic.Int64
	deduplicatedEventsTotal   atomic.Int64
	lastPendingBacklog        atomic.Int64
	lastBatchSize             atomic.Int64
}

// NewIngestionService constructs a transactional Alertmanager ingestion service.
func NewIngestionService(
	pool *pgxpool.Pool,
	alertsRepo *Repository,
	servicesRepo *services.Repository,
	jobsRepo *jobs.Repository,
	auditRepo *audit.Repository,
	logger *slog.Logger,
) *IngestionService {
	if logger == nil {
		logger = slog.Default()
	}
	return &IngestionService{
		pool:           pool,
		alerts:         alertsRepo,
		services:       servicesRepo,
		jobs:           jobsRepo,
		audit:          auditRepo,
		logger:         logger,
		maxPendingJobs: defaultMaxPendingJobs,
		maxBatchAlerts: defaultMaxBatchAlerts,
	}
}

// ConfigureControls updates bounded batch and queue backpressure thresholds on the ingestion service.
func (s *IngestionService) ConfigureControls(maxPendingJobs, maxBatchAlerts int) {
	if s == nil {
		return
	}
	if maxPendingJobs > 0 {
		s.maxPendingJobs = maxPendingJobs
	}
	if maxBatchAlerts > 0 && maxBatchAlerts <= maxAlertsPerWebhook {
		s.maxBatchAlerts = maxBatchAlerts
	}
}

// MetricsSnapshot returns atomic ingestion throughput and backpressure counters.
func (s *IngestionService) MetricsSnapshot() IngestionMetricsSnapshot {
	if s == nil {
		return IngestionMetricsSnapshot{}
	}
	return IngestionMetricsSnapshot{
		RequestsTotal:             s.requestsTotal.Load(),
		BatchesRejectedTotal:      s.batchesRejectedTotal.Load(),
		BackpressureRejectedTotal: s.backpressureRejectedTotal.Load(),
		AcceptedEventsTotal:       s.acceptedEventsTotal.Load(),
		DeduplicatedEventsTotal:   s.deduplicatedEventsTotal.Load(),
		LastPendingBacklog:        s.lastPendingBacklog.Load(),
		LastBatchSize:             s.lastBatchSize.Load(),
		MaxPendingJobs:            s.maxPendingJobs,
		MaxBatchAlerts:            s.maxBatchAlerts,
	}
}

// IngestAlertmanagerWebhook persists an Alertmanager webhook batch in a single ACID transaction,
// guaranteeing durable storage before the HTTP endpoint returns 202 Accepted and preventing duplicate
// records or jobs across repeated deliveries.
func (s *IngestionService) IngestAlertmanagerWebhook(
	ctx context.Context,
	target WebhookTarget,
	payload AlertmanagerWebhookPayload,
	requestID string,
) (WebhookIngestResult, error) {
	if s == nil || s.pool == nil || s.alerts == nil || s.jobs == nil {
		return WebhookIngestResult{}, errors.New("ingestion service dependencies unavailable")
	}

	s.requestsTotal.Add(1)
	s.lastBatchSize.Store(int64(len(payload.Alerts)))

	batchLimit := s.maxBatchAlerts
	if batchLimit <= 0 || batchLimit > maxAlertsPerWebhook {
		batchLimit = maxAlertsPerWebhook
	}
	if len(payload.Alerts) > batchLimit {
		s.batchesRejectedTotal.Add(1)
		return WebhookIngestResult{}, fmt.Errorf("%w: received %d alerts, max %d", ErrBatchLimitExceeded, len(payload.Alerts), batchLimit)
	}

	maxPending := s.maxPendingJobs
	if maxPending <= 0 {
		maxPending = defaultMaxPendingJobs
	}
	backlog, bErr := s.jobs.CountPendingBacklog(ctx, maxPending)
	if bErr != nil {
		return WebhookIngestResult{}, fmt.Errorf("check ingestion backlog: %w", bErr)
	}
	s.lastPendingBacklog.Store(int64(backlog))
	if backlog >= maxPending {
		s.backpressureRejectedTotal.Add(1)
		s.logger.Warn("alert ingestion rejected due to queue backpressure",
			slog.String("request_id", requestID),
			slog.String("organization_id", target.OrganizationID.String()),
			slog.Int("pending_backlog", backlog),
			slog.Int("max_pending_jobs", maxPending),
		)
		return WebhookIngestResult{}, fmt.Errorf("%w: pending=%d max=%d", ErrBackpressureActive, backlog, maxPending)
	}

	result := WebhookIngestResult{
		Status:         "accepted",
		OrganizationID: target.OrganizationID,
		AlertEventIDs:  make([]uuid.UUID, 0, len(payload.Alerts)),
	}

	err := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		serviceCache := make(map[string]*uuid.UUID)
		for _, rawAlert := range payload.Alerts {
			norm := NormalizeAlert(rawAlert)

			var serviceID *uuid.UUID
			if s.services != nil && norm.ServiceSlug != "" {
				cacheKey := norm.ServiceSlug + "|" + norm.Environment
				if cached, hit := serviceCache[cacheKey]; hit {
					serviceID = cached
				} else {
					resolvedID, svcErr := s.services.ResolveServiceIDTx(ctx, tx, target.OrganizationID, norm.ServiceSlug, norm.Environment)
					if svcErr != nil {
						return fmt.Errorf("resolve service identity: %w", svcErr)
					}
					serviceCache[cacheKey] = resolvedID
					serviceID = resolvedID
				}
			}

			ev, created, recErr := s.alerts.RecordEventTx(ctx, tx, target.OrganizationID, RecordEventParams{
				AlertSourceID:   target.AlertSourceID,
				ServiceID:       serviceID,
				Fingerprint:     norm.Fingerprint,
				DedupKey:        norm.DedupKey,
				Status:          norm.Status,
				Severity:        norm.Severity,
				Title:           norm.Title,
				Labels:          norm.Labels,
				Annotations:     norm.Annotations,
				SourceTimestamp: norm.SourceTimestamp,
			})
			if recErr != nil {
				return fmt.Errorf("record alert event: %w", recErr)
			}

			result.AlertEventIDs = append(result.AlertEventIDs, ev.ID)
			if !created {
				result.Deduplicated++
				continue
			}

			result.Accepted++

			outboxPayload := map[string]any{
				"alert_event_id":   ev.ID.String(),
				"organization_id":  ev.OrganizationID.String(),
				"fingerprint":      ev.Fingerprint,
				"dedup_key":        ev.DedupKey,
				"status":           ev.Status,
				"severity":         ev.Severity,
				"title":            ev.Title,
				"source_timestamp": ev.SourceTimestamp.UTC().Format(time.RFC3339Nano),
				"ingested_at":      ev.IngestedAt.UTC().Format(time.RFC3339Nano),
				"request_id":       requestID,
			}
			if ev.ServiceID != nil {
				outboxPayload["service_id"] = ev.ServiceID.String()
			}
			if ev.AlertSourceID != nil {
				outboxPayload["alert_source_id"] = ev.AlertSourceID.String()
			}

			outboxEv, obErr := s.jobs.AppendOutboxTx(ctx, tx, target.OrganizationID, OutboxAggregateAlertEvent, ev.ID, OutboxEventAlertIngested, outboxPayload)
			if obErr != nil {
				return fmt.Errorf("append outbox event: %w", obErr)
			}

			jobDedupKey := "alert_event:" + ev.ID.String()
			jobPayload := map[string]any{
				"alert_event_id":   ev.ID.String(),
				"outbox_event_id":  outboxEv.ID.String(),
				"organization_id":  ev.OrganizationID.String(),
				"fingerprint":      ev.Fingerprint,
				"status":           ev.Status,
				"severity":         ev.Severity,
				"source_timestamp": ev.SourceTimestamp.UTC().Format(time.RFC3339Nano),
			}
			if _, _, jobErr := s.jobs.EnqueueIdempotentTx(ctx, tx, jobs.EnqueueParams{
				OrganizationID: target.OrganizationID,
				JobType:        JobTypeProcessAlertEvent,
				DedupKey:       &jobDedupKey,
				Payload:        jobPayload,
			}); jobErr != nil {
				return fmt.Errorf("enqueue alert processing job: %w", jobErr)
			}

			if s.audit != nil {
				auditMeta := map[string]any{
					"fingerprint": ev.Fingerprint,
					"dedup_key":   ev.DedupKey,
					"status":      ev.Status,
					"severity":    ev.Severity,
				}
				if ev.AlertSourceID != nil {
					auditMeta["alert_source_id"] = ev.AlertSourceID.String()
				}
				if _, auditErr := s.audit.AppendTx(ctx, tx, audit.AppendParams{
					OrganizationID: target.OrganizationID,
					ActorType:      "webhook",
					Action:         "alert.ingested",
					ResourceType:   "alert_event",
					ResourceID:     ev.ID.String(),
					Outcome:        "success",
					RequestID:      requestID,
					Metadata:       auditMeta,
				}); auditErr != nil {
					return fmt.Errorf("append alert audit event: %w", auditErr)
				}
			}
		}
		return nil
	})
	if err != nil {
		return WebhookIngestResult{}, err
	}

	s.acceptedEventsTotal.Add(int64(result.Accepted))
	s.deduplicatedEventsTotal.Add(int64(result.Deduplicated))
	s.logger.Info("alertmanager webhook ingested",
		slog.String("request_id", requestID),
		slog.String("organization_id", target.OrganizationID.String()),
		slog.Int("accepted", result.Accepted),
		slog.Int("deduplicated", result.Deduplicated),
	)
	return result, nil
}
