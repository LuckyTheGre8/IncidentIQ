package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

// AlertTransitionSink receives validated alert events processed from the durable outbox.
type AlertTransitionSink interface {
	HandleProcessedAlertEvent(ctx context.Context, ev AlertEvent) error
}

// OutboxProcessor consumes JobTypeProcessAlertEvent jobs, loads the persisted AlertEvent,
// invokes any registered downstream sink (such as incident correlation), and updates
// transactional outbox status and audit records on completion or dead-letter.
type OutboxProcessor struct {
	alerts      *Repository
	jobs        *jobs.Repository
	audit       *audit.Repository
	sink        AlertTransitionSink
	suppression *SuppressionService
	logger      *slog.Logger
}

// NewOutboxProcessor constructs a processor for ingested alert outbox jobs.
func NewOutboxProcessor(
	alertsRepo *Repository,
	jobsRepo *jobs.Repository,
	auditRepo *audit.Repository,
	sink AlertTransitionSink,
	logger *slog.Logger,
) *OutboxProcessor {
	if logger == nil {
		logger = slog.Default()
	}
	return &OutboxProcessor{
		alerts: alertsRepo,
		jobs:   jobsRepo,
		audit:  auditRepo,
		sink:   sink,
		logger: logger,
	}
}

// SetSuppressionService attaches a maintenance-window and inhibition evaluator to the processor.
func (p *OutboxProcessor) SetSuppressionService(svc *SuppressionService) {
	p.suppression = svc
}

// ProcessJob handles one alert_event.process job idempotently.
func (p *OutboxProcessor) ProcessJob(ctx context.Context, job jobs.Job) error {
	if p == nil || p.alerts == nil || p.jobs == nil {
		return errors.New("alert outbox processor dependencies unavailable")
	}

	alertEventID, err := parsePayloadUUID(job.Payload, "alert_event_id")
	if err != nil {
		return fmt.Errorf("invalid alert_event_id in job payload: %w", err)
	}

	ev, err := p.alerts.GetEventByID(ctx, job.OrganizationID, alertEventID)
	if err != nil {
		return fmt.Errorf("load alert event %s: %w", alertEventID, err)
	}

	suppressed := false
	if p.suppression != nil {
		var supErr error
		suppressed, _, supErr = p.suppression.EvaluateSuppression(ctx, ev)
		if supErr != nil {
			return fmt.Errorf("evaluate alert suppression: %w", supErr)
		}
	}

	if !suppressed && p.sink != nil {
		if err := p.sink.HandleProcessedAlertEvent(ctx, ev); err != nil {
			return fmt.Errorf("process alert transition (%s): %w", ev.Status, err)
		}
	}

	if rawOutbox, ok := job.Payload["outbox_event_id"]; ok {
		if outboxStr, ok := rawOutbox.(string); ok && outboxStr != "" {
			outboxID, parseErr := uuid.Parse(outboxStr)
			if parseErr != nil {
				return fmt.Errorf("invalid outbox_event_id %q: %w", outboxStr, parseErr)
			}
			if err := p.jobs.MarkOutboxPublished(ctx, job.OrganizationID, outboxID); err != nil {
				return err
			}
		}
	}

	p.logger.Info("alert outbox event processed",
		slog.String("job_id", job.ID.String()),
		slog.String("organization_id", job.OrganizationID.String()),
		slog.String("alert_event_id", ev.ID.String()),
		slog.String("fingerprint", ev.Fingerprint),
		slog.String("status", ev.Status),
	)
	return nil
}

// HandleDeadLetter records terminal outbox failure and appends an audit entry when a job exhausts retries.
func (p *OutboxProcessor) HandleDeadLetter(ctx context.Context, job jobs.Job, reason string) {
	if p == nil || job.JobType != JobTypeProcessAlertEvent {
		return
	}

	if p.jobs != nil {
		if outboxID, err := parsePayloadUUID(job.Payload, "outbox_event_id"); err == nil {
			if markErr := p.jobs.MarkOutboxFailed(ctx, job.OrganizationID, outboxID); markErr != nil {
				p.logger.Error("failed to mark outbox event failed",
					slog.String("job_id", job.ID.String()),
					slog.String("outbox_event_id", outboxID.String()),
					slog.String("error", security.RedactText(markErr.Error())),
				)
			}
		}
	}

	if p.audit != nil {
		resourceID := job.ID.String()
		if alertID, err := parsePayloadUUID(job.Payload, "alert_event_id"); err == nil {
			resourceID = alertID.String()
		}
		_, _ = p.audit.Append(ctx, audit.AppendParams{
			OrganizationID: job.OrganizationID,
			ActorType:      "system",
			Action:         "alert.processing_dead_letter",
			ResourceType:   "alert_event",
			ResourceID:     resourceID,
			Outcome:        "failure",
			Metadata: map[string]any{
				"job_id":       job.ID.String(),
				"attempts":     job.Attempts,
				"max_attempts": job.MaxAttempts,
				"last_error":   security.RedactText(reason),
			},
		})
	}
}

func parsePayloadUUID(payload map[string]any, key string) (uuid.UUID, error) {
	if payload == nil {
		return uuid.Nil, fmt.Errorf("missing %s", key)
	}
	raw, ok := payload[key]
	if !ok {
		return uuid.Nil, fmt.Errorf("missing %s", key)
	}
	str, ok := raw.(string)
	if !ok || str == "" {
		return uuid.Nil, fmt.Errorf("%s must be a UUID string", key)
	}
	return uuid.Parse(str)
}
