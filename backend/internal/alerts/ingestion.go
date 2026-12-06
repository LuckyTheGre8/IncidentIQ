package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
)

// IngestionService atomically validates, normalizes, deduplicates, and persists incoming alert events,
// along with transactional outbox events, durable worker jobs, and audit records.
type IngestionService struct {
	pool     *pgxpool.Pool
	alerts   *Repository
	services *services.Repository
	jobs     *jobs.Repository
	audit    *audit.Repository
	logger   *slog.Logger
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
		pool:     pool,
		alerts:   alertsRepo,
		services: servicesRepo,
		jobs:     jobsRepo,
		audit:    auditRepo,
		logger:   logger,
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

	result := WebhookIngestResult{
		Status:         "accepted",
		OrganizationID: target.OrganizationID,
		AlertEventIDs:  make([]uuid.UUID, 0, len(payload.Alerts)),
	}

	err := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		for _, rawAlert := range payload.Alerts {
			norm := NormalizeAlert(rawAlert)

			var serviceID *uuid.UUID
			if s.services != nil && norm.ServiceSlug != "" {
				resolvedID, svcErr := s.services.ResolveServiceIDTx(ctx, tx, target.OrganizationID, norm.ServiceSlug, norm.Environment)
				if svcErr != nil {
					return fmt.Errorf("resolve service identity: %w", svcErr)
				}
				serviceID = resolvedID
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

	s.logger.Info("alertmanager webhook ingested",
		slog.String("request_id", requestID),
		slog.String("organization_id", target.OrganizationID.String()),
		slog.Int("accepted", result.Accepted),
		slog.Int("deduplicated", result.Deduplicated),
	)
	return result, nil
}
