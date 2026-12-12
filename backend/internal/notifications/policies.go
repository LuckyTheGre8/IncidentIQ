package notifications

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
)

// EscalationPolicy routes incidents meeting a severity threshold to a destination after an optional delay.
type EscalationPolicy struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	Name           string    `json:"name"`
	MinSeverity    string    `json:"min_severity"`
	DelayMinutes   int       `json:"delay_minutes"`
	DestinationID  uuid.UUID `json:"destination_id"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// CreateEscalationPolicyParams defines validated inputs for creating an escalation policy.
type CreateEscalationPolicyParams struct {
	Name          string
	MinSeverity   string
	DelayMinutes  int
	DestinationID uuid.UUID
	Enabled       *bool
}

// NotificationPreference stores a user's opt-in/opt-out preference for an event type and channel.
type NotificationPreference struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	UserID         uuid.UUID `json:"user_id"`
	EventType      string    `json:"event_type"`
	Channel        string    `json:"channel"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// CreateEscalationPolicy persists a tenant-scoped incident escalation policy.
func (r *Repository) CreateEscalationPolicy(
	ctx context.Context,
	orgID uuid.UUID,
	params CreateEscalationPolicyParams,
) (EscalationPolicy, error) {
	name := strings.TrimSpace(params.Name)
	sev := strings.ToLower(strings.TrimSpace(params.MinSeverity))
	if name == "" {
		return EscalationPolicy{}, fmt.Errorf("%w: policy name is required", ErrInvalidTarget)
	}
	if !incidents.IsValidSeverity(sev) {
		return EscalationPolicy{}, fmt.Errorf("%w: invalid min_severity %q", ErrInvalidTarget, params.MinSeverity)
	}
	if params.DelayMinutes < 0 || params.DelayMinutes > 1440 {
		return EscalationPolicy{}, fmt.Errorf("%w: delay_minutes must be between 0 and 1440", ErrInvalidTarget)
	}
	if _, err := r.GetDestination(ctx, orgID, params.DestinationID); err != nil {
		return EscalationPolicy{}, err
	}

	enabled := true
	if params.Enabled != nil {
		enabled = *params.Enabled
	}

	var p EscalationPolicy
	err := r.pool.QueryRow(ctx, `
		INSERT INTO escalation_policies (organization_id, name, min_severity, delay_minutes, destination_id, enabled)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, organization_id, name, min_severity, delay_minutes, destination_id, enabled, created_at, updated_at
	`, orgID, name, sev, params.DelayMinutes, params.DestinationID, enabled).Scan(
		&p.ID, &p.OrganizationID, &p.Name, &p.MinSeverity, &p.DelayMinutes,
		&p.DestinationID, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return EscalationPolicy{}, database.MapPgError("create escalation policy", err)
	}
	return p, nil
}

// ListEscalationPolicies returns all escalation policies for an organization.
func (r *Repository) ListEscalationPolicies(ctx context.Context, orgID uuid.UUID) ([]EscalationPolicy, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, name, min_severity, delay_minutes, destination_id, enabled, created_at, updated_at
		FROM escalation_policies
		WHERE organization_id = $1
		ORDER BY delay_minutes ASC, created_at ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list escalation policies: %w", err)
	}
	defer rows.Close()

	out := make([]EscalationPolicy, 0)
	for rows.Next() {
		var p EscalationPolicy
		if err := rows.Scan(
			&p.ID, &p.OrganizationID, &p.Name, &p.MinSeverity, &p.DelayMinutes,
			&p.DestinationID, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertPreference creates or updates a user's notification channel preference inside an organization.
func (r *Repository) UpsertPreference(
	ctx context.Context,
	orgID, userID uuid.UUID,
	eventType, channel string,
	enabled bool,
) (NotificationPreference, error) {
	ev := strings.TrimSpace(eventType)
	ch := strings.ToLower(strings.TrimSpace(channel))
	if ev == "" {
		return NotificationPreference{}, fmt.Errorf("%w: event_type is required", ErrInvalidTarget)
	}
	if !IsValidChannel(ch) {
		return NotificationPreference{}, ErrInvalidChannel
	}

	var pref NotificationPreference
	err := r.pool.QueryRow(ctx, `
		INSERT INTO notification_preferences (organization_id, user_id, event_type, channel, enabled)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (organization_id, user_id, event_type, channel) DO UPDATE
		SET enabled = EXCLUDED.enabled, updated_at = NOW()
		RETURNING id, organization_id, user_id, event_type, channel, enabled, created_at, updated_at
	`, orgID, userID, ev, ch, enabled).Scan(
		&pref.ID, &pref.OrganizationID, &pref.UserID, &pref.EventType,
		&pref.Channel, &pref.Enabled, &pref.CreatedAt, &pref.UpdatedAt,
	)
	if err != nil {
		return NotificationPreference{}, database.MapPgError("upsert notification preference", err)
	}
	return pref, nil
}

// ListUserPreferences lists a user's notification preferences within an organization.
func (r *Repository) ListUserPreferences(ctx context.Context, orgID, userID uuid.UUID) ([]NotificationPreference, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, organization_id, user_id, event_type, channel, enabled, created_at, updated_at
		FROM notification_preferences
		WHERE organization_id = $1 AND user_id = $2
		ORDER BY event_type ASC, channel ASC
	`, orgID, userID)
	if err != nil {
		return nil, fmt.Errorf("list notification preferences: %w", err)
	}
	defer rows.Close()

	out := make([]NotificationPreference, 0)
	for rows.Next() {
		var p NotificationPreference
		if err := rows.Scan(
			&p.ID, &p.OrganizationID, &p.UserID, &p.EventType,
			&p.Channel, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// EvaluateEscalationsForIncident enqueues idempotent notifications for any matching enabled escalation policies.
func (d *Dispatcher) EvaluateEscalationsForIncident(
	ctx context.Context,
	orgID, incidentID uuid.UUID,
	serviceSlug string,
) ([]Delivery, error) {
	inc, err := d.incRepo.GetIncidentByID(ctx, orgID, incidentID)
	if err != nil {
		return nil, err
	}
	if inc.Status == incidents.StatusResolved || inc.Status == incidents.StatusClosed {
		return nil, nil
	}

	policies, err := d.repo.ListEscalationPolicies(ctx, orgID)
	if err != nil {
		return nil, err
	}

	incRank := incidents.SeverityRank(inc.Severity)
	deliveries := make([]Delivery, 0)
	for _, policy := range policies {
		if !policy.Enabled {
			continue
		}
		if incRank < incidents.SeverityRank(policy.MinSeverity) {
			continue
		}

		dedupKey := fmt.Sprintf("esc:%s:%s", inc.ID.String(), policy.ID.String())
		deliv, _, enqErr := d.EnqueueIncidentNotification(ctx, DispatchRequest{
			OrganizationID: orgID,
			IncidentID:     inc.ID,
			DestinationID:  policy.DestinationID,
			EventType:      EventIncidentEscalated,
			DedupKey:       dedupKey,
			ServiceSlug:    serviceSlug,
			Note:           fmt.Sprintf("Matched escalation policy %q (min_severity=%s)", policy.Name, policy.MinSeverity),
			Delay:          time.Duration(policy.DelayMinutes) * time.Minute,
		})
		if enqErr != nil {
			d.logger.Warn("skip escalation notification", "policy_id", policy.ID, "error", enqErr)
			continue
		}
		deliveries = append(deliveries, deliv)
	}
	return deliveries, nil
}
