package notifications

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// JobTypeDeliverNotification identifies durable notification delivery jobs.
	JobTypeDeliverNotification = "deliver_notification"

	defaultDeliveryMaxAttempts = 3
)

// DispatchRequest specifies one incident notification to enqueue durably.
type DispatchRequest struct {
	OrganizationID uuid.UUID
	IncidentID     uuid.UUID
	DestinationID  uuid.UUID
	EventType      string
	DedupKey       string
	ServiceSlug    string
	Note           string
	ActorUserID    *uuid.UUID
	RequestID      string
	Delay          time.Duration
}

// Dispatcher queues idempotent notifications and executes durable worker delivery attempts.
type Dispatcher struct {
	pool     *pgxpool.Pool
	repo     *Repository
	incRepo  *incidents.Repository
	jobsRepo *jobs.Repository
	audit    *audit.Repository
	adapters map[string]Adapter
	logger   *slog.Logger
}

// NewDispatcher constructs a notification Dispatcher with the given channel adapters.
func NewDispatcher(
	pool *pgxpool.Pool,
	repo *Repository,
	incRepo *incidents.Repository,
	jobsRepo *jobs.Repository,
	auditRepo *audit.Repository,
	logger *slog.Logger,
	adapters ...Adapter,
) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	adapterMap := make(map[string]Adapter, len(adapters))
	for _, a := range adapters {
		if a != nil {
			adapterMap[a.Channel()] = a
		}
	}
	return &Dispatcher{
		pool:     pool,
		repo:     repo,
		incRepo:  incRepo,
		jobsRepo: jobsRepo,
		audit:    auditRepo,
		adapters: adapterMap,
		logger:   logger,
	}
}

// EnqueueIncidentNotification persists a delivery row and durable job atomically.
// Duplicate dedup_key requests return the existing delivery without creating duplicate jobs.
func (d *Dispatcher) EnqueueIncidentNotification(ctx context.Context, req DispatchRequest) (Delivery, bool, error) {
	inc, err := d.incRepo.GetIncidentByID(ctx, req.OrganizationID, req.IncidentID)
	if err != nil {
		return Delivery{}, false, err
	}
	dest, err := d.repo.GetDestination(ctx, req.OrganizationID, req.DestinationID)
	if err != nil {
		return Delivery{}, false, err
	}
	if !dest.Enabled {
		return Delivery{}, false, fmt.Errorf("%w: destination %q is disabled", ErrInvalidTarget, dest.Name)
	}

	dedupKey := strings.TrimSpace(req.DedupKey)
	if dedupKey == "" {
		dedupKey = fmt.Sprintf("notify:%s:%s:%s:%s", req.IncidentID, req.DestinationID, req.EventType, uuid.NewString())
	}

	subject, body := RenderNotification(TemplateData{
		IncidentID:     inc.ID.String(),
		IncidentNumber: inc.IncidentNumber,
		Title:          inc.Title,
		Severity:       inc.Severity,
		Status:         inc.Status,
		ServiceSlug:    req.ServiceSlug,
		EventType:      req.EventType,
		Note:           req.Note,
	})

	runAfter := time.Now().UTC()
	if req.Delay > 0 {
		runAfter = runAfter.Add(req.Delay)
	}

	var delivery Delivery
	var created bool
	txErr := database.WithTx(ctx, d.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO notification_deliveries (
				organization_id, incident_id, destination_id, event_type, dedup_key,
				status, attempts, max_attempts, subject, body
			)
			VALUES ($1,$2,$3,$4,$5,'pending',0,$6,$7,$8)
			ON CONFLICT (organization_id, dedup_key) DO NOTHING
			RETURNING id, organization_id, incident_id, destination_id, event_type, dedup_key,
				status, attempts, max_attempts, subject, body, last_error,
				next_retry_at, sent_at, created_at, updated_at
		`, req.OrganizationID, req.IncidentID, req.DestinationID, req.EventType, dedupKey, defaultDeliveryMaxAttempts, subject, body)

		scanErr := row.Scan(
			&delivery.ID, &delivery.OrganizationID, &delivery.IncidentID, &delivery.DestinationID,
			&delivery.EventType, &delivery.DedupKey, &delivery.Status, &delivery.Attempts,
			&delivery.MaxAttempts, &delivery.Subject, &delivery.Body, &delivery.LastError,
			&delivery.NextRetryAt, &delivery.SentAt, &delivery.CreatedAt, &delivery.UpdatedAt,
		)
		if scanErr != nil {
			if errors.Is(scanErr, pgx.ErrNoRows) {
				// Duplicate dedup_key — return existing record idempotently.
				existingRow := tx.QueryRow(ctx, `
					SELECT id, organization_id, incident_id, destination_id, event_type, dedup_key,
						status, attempts, max_attempts, subject, body, last_error,
						next_retry_at, sent_at, created_at, updated_at
					FROM notification_deliveries
					WHERE organization_id = $1 AND dedup_key = $2
				`, req.OrganizationID, dedupKey)
				existing, err := scanDelivery(existingRow)
				if err != nil {
					return err
				}
				delivery = existing
				created = false
				return nil
			}
			return fmt.Errorf("insert notification delivery: %w", scanErr)
		}
		created = true

		jobDedup := "notif:" + delivery.ID.String()
		_, jobErr := d.jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: req.OrganizationID,
			JobType:        JobTypeDeliverNotification,
			DedupKey:       &jobDedup,
			MaxAttempts:    delivery.MaxAttempts,
			RunAfter:       runAfter,
			Payload: map[string]any{
				"delivery_id":    delivery.ID.String(),
				"incident_id":    req.IncidentID.String(),
				"destination_id": req.DestinationID.String(),
			},
		})
		if jobErr != nil {
			return fmt.Errorf("enqueue notification job: %w", jobErr)
		}

		if d.audit != nil {
			if _, err := d.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: req.OrganizationID,
				ActorUserID:    req.ActorUserID,
				ActorType:      actorTypeFor(req.ActorUserID),
				Action:         "notification.enqueued",
				ResourceType:   "notification_delivery",
				ResourceID:     delivery.ID.String(),
				Outcome:        "success",
				RequestID:      req.RequestID,
				Metadata: map[string]any{
					"incident_id":    req.IncidentID.String(),
					"destination_id": req.DestinationID.String(),
					"channel":        dest.Channel,
					"event_type":     req.EventType,
				},
			}); err != nil {
				return fmt.Errorf("record notification audit: %w", err)
			}
		}
		return nil
	})
	if txErr != nil {
		return Delivery{}, false, txErr
	}
	return delivery, created, nil
}

// ProcessJob executes one claimed notification delivery job via the channel adapter.
func (d *Dispatcher) ProcessJob(ctx context.Context, job jobs.Job) error {
	rawID, ok := job.Payload["delivery_id"].(string)
	if !ok {
		return nil
	}
	deliveryID, err := uuid.Parse(rawID)
	if err != nil {
		return nil
	}

	delivery, err := d.repo.GetDelivery(ctx, job.OrganizationID, deliveryID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil
		}
		return err
	}
	// Idempotent guard: already delivered.
	if delivery.Status == DeliverySent {
		return nil
	}

	dest, err := d.repo.GetDestination(ctx, job.OrganizationID, delivery.DestinationID)
	if err != nil {
		_ = d.updateDeliveryState(ctx, delivery.ID, DeliveryFailed, job.Attempts, err.Error(), false)
		return nil
	}
	adapter, ok := d.adapters[dest.Channel]
	if !ok {
		_ = d.updateDeliveryState(ctx, delivery.ID, DeliveryFailed, job.Attempts, fmt.Sprintf("no adapter registered for channel %q", dest.Channel), false)
		return nil
	}

	plainSecret, err := d.repo.DecryptSecret(dest)
	if err != nil {
		_ = d.updateDeliveryState(ctx, delivery.ID, DeliveryFailed, job.Attempts, err.Error(), false)
		return nil
	}

	msg := Message{
		DeliveryID:     delivery.ID,
		OrganizationID: delivery.OrganizationID,
		IncidentID:     delivery.IncidentID,
		EventType:      delivery.EventType,
		Subject:        delivery.Subject,
		Body:           delivery.Body,
	}
	sendErr := adapter.Send(ctx, msg, ResolvedDestination{
		Destination:     dest,
		PlaintextSecret: plainSecret,
	})
	if sendErr == nil {
		_ = d.updateDeliveryState(ctx, delivery.ID, DeliverySent, job.Attempts, "", true)
		return nil
	}

	safeErr := security.RedactText(sendErr.Error())
	if IsPermanent(sendErr) {
		_ = d.updateDeliveryState(ctx, delivery.ID, DeliveryFailed, job.Attempts, safeErr, false)
		return nil
	}

	_ = d.updateDeliveryState(ctx, delivery.ID, DeliveryRetrying, job.Attempts, safeErr, false)
	return sendErr
}

// HandleDeadLetter records permanent dead-letter status on the notification delivery when worker retries exhaust.
func (d *Dispatcher) HandleDeadLetter(ctx context.Context, job jobs.Job, reason string) {
	if job.JobType != JobTypeDeliverNotification {
		return
	}
	rawID, ok := job.Payload["delivery_id"].(string)
	if !ok {
		return
	}
	deliveryID, err := uuid.Parse(rawID)
	if err != nil {
		return
	}
	_ = d.updateDeliveryState(ctx, deliveryID, DeliveryDeadLetter, job.Attempts, security.RedactText(reason), false)
}

// ReplayDelivery resets a failed or dead-letter delivery back to pending and enqueues a new durable job.
func (d *Dispatcher) ReplayDelivery(ctx context.Context, orgID, deliveryID, actorUserID uuid.UUID, requestID string) (Delivery, error) {
	delivery, err := d.repo.GetDelivery(ctx, orgID, deliveryID)
	if err != nil {
		return Delivery{}, err
	}
	if delivery.Status == DeliverySent {
		return delivery, nil
	}

	var updated Delivery
	txErr := database.WithTx(ctx, d.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE notification_deliveries
			SET status = 'pending', last_error = '', next_retry_at = NULL, updated_at = NOW()
			WHERE organization_id = $1 AND id = $2
			RETURNING id, organization_id, incident_id, destination_id, event_type, dedup_key,
				status, attempts, max_attempts, subject, body, last_error,
				next_retry_at, sent_at, created_at, updated_at
		`, orgID, deliveryID)
		var scanErr error
		updated, scanErr = scanDelivery(row)
		if scanErr != nil {
			return scanErr
		}

		replayDedup := fmt.Sprintf("notif-replay:%s:%d", deliveryID, time.Now().UnixNano())
		_, jobErr := d.jobsRepo.EnqueueTx(ctx, tx, jobs.EnqueueParams{
			OrganizationID: orgID,
			JobType:        JobTypeDeliverNotification,
			DedupKey:       &replayDedup,
			MaxAttempts:    delivery.MaxAttempts,
			RunAfter:       time.Now().UTC(),
			Payload: map[string]any{
				"delivery_id":    deliveryID.String(),
				"incident_id":    delivery.IncidentID.String(),
				"destination_id": delivery.DestinationID.String(),
			},
		})
		if jobErr != nil {
			return jobErr
		}
		if d.audit != nil {
			_, _ = d.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "notification.replayed",
				ResourceType:   "notification_delivery",
				ResourceID:     deliveryID.String(),
				Outcome:        "success",
				RequestID:      requestID,
			})
		}
		return nil
	})
	if txErr != nil {
		return Delivery{}, txErr
	}
	return updated, nil
}

func (d *Dispatcher) updateDeliveryState(ctx context.Context, deliveryID uuid.UUID, status string, attempts int, lastErr string, markSent bool) error {
	if len(lastErr) > 1000 {
		lastErr = lastErr[:1000]
	}
	var sentAt *time.Time
	var nextRetry *time.Time
	now := time.Now().UTC()
	if markSent {
		sentAt = &now
	} else if status == DeliveryRetrying {
		t := now.Add(5 * time.Second)
		nextRetry = &t
	}
	_, err := d.pool.Exec(ctx, `
		UPDATE notification_deliveries
		SET status = $2,
			attempts = GREATEST(attempts, $3),
			last_error = $4,
			next_retry_at = $5,
			sent_at = COALESCE(sent_at, $6),
			updated_at = NOW()
		WHERE id = $1
	`, deliveryID, status, attempts, lastErr, nextRetry, sentAt)
	return err
}

func actorTypeFor(actor *uuid.UUID) string {
	if actor == nil {
		return "system"
	}
	return "user"
}

// RegisteredChannels returns sorted notification channel names active in this dispatcher.
func (d *Dispatcher) RegisteredChannels() []string {
	if d == nil || len(d.adapters) == 0 {
		return []string{}
	}
	channels := make([]string, 0, len(d.adapters))
	for ch := range d.adapters {
		channels = append(channels, ch)
	}
	sort.Strings(channels)
	return channels
}

// TestDestination dispatches a synthetic, secret-redacted connectivity check via the configured channel adapter.
func (d *Dispatcher) TestDestination(ctx context.Context, orgID, destID uuid.UUID) (Destination, error) {
	if d == nil || d.repo == nil {
		return Destination{}, errors.New("notification dispatcher unavailable")
	}
	dest, err := d.repo.GetDestination(ctx, orgID, destID)
	if err != nil {
		return Destination{}, err
	}
	secret, err := d.repo.DecryptSecret(dest)
	if err != nil {
		return dest, err
	}
	adapter, ok := d.adapters[dest.Channel]
	if !ok {
		return dest, fmt.Errorf("notification channel %q has no registered adapter", dest.Channel)
	}
	msg := Message{
		DeliveryID:     uuid.New(),
		OrganizationID: orgID,
		IncidentID:     uuid.Nil,
		EventType:      "incidentiq.connection_test",
		Severity:       "informational",
		Subject:        "[IncidentIQ] Notification destination connection test",
		Body:           fmt.Sprintf("Synthetic connection verification for destination %q (%s).", dest.Name, dest.Channel),
	}
	sendErr := adapter.Send(ctx, msg, ResolvedDestination{
		Destination:     dest,
		PlaintextSecret: secret,
	})
	return dest, sendErr
}
