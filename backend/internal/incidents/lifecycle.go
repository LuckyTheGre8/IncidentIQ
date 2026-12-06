package incidents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrInvalidStatus indicates an unrecognized lifecycle status string.
	ErrInvalidStatus = errors.New("invalid incident status")
	// ErrInvalidSeverity indicates an unrecognized severity level string.
	ErrInvalidSeverity = errors.New("invalid incident severity")
	// ErrInvalidTransition indicates a transition disallowed by the documented incident state machine.
	ErrInvalidTransition = errors.New("invalid incident state transition")
	// ErrEmptyReason indicates a required reason or comment is missing.
	ErrEmptyReason = errors.New("reason or summary is required")
	// ErrInvalidAssignee indicates the requested assignee is not an active member of the organization.
	ErrInvalidAssignee = errors.New("assignee must be an active member of the organization")
)

var allowedTransitions = map[string]map[string]bool{
	StatusOpen: {
		StatusAcknowledged:  true,
		StatusInvestigating: true,
		StatusResolved:      true,
	},
	StatusAcknowledged: {
		StatusInvestigating: true,
		StatusResolved:      true,
	},
	StatusInvestigating: {
		StatusResolved: true,
	},
	StatusResolved: {
		StatusOpen:   true,
		StatusClosed: true,
	},
	StatusClosed: {},
}

// IsValidStatus reports whether status is one of the documented v1 incident states.
func IsValidStatus(status string) bool {
	_, ok := allowedTransitions[strings.ToLower(strings.TrimSpace(status))]
	return ok
}

// ValidateTransition enforces the documented v1 lifecycle state machine.
func ValidateTransition(from, to string) error {
	fromNorm := strings.ToLower(strings.TrimSpace(from))
	toNorm := strings.ToLower(strings.TrimSpace(to))
	if !IsValidStatus(fromNorm) {
		return fmt.Errorf("%w: %q", ErrInvalidStatus, from)
	}
	if !IsValidStatus(toNorm) {
		return fmt.Errorf("%w: %q", ErrInvalidStatus, to)
	}
	targets := allowedTransitions[fromNorm]
	if !targets[toNorm] {
		return fmt.Errorf("%w: cannot transition from %q to %q", ErrInvalidTransition, fromNorm, toNorm)
	}
	return nil
}

// SeverityMappingConfig defines rule, label, and service-tier severity mapping rules.
type SeverityMappingConfig struct {
	RuleOverrides map[string]string
	LabelAliases  map[string]string
	DefaultLevel  string
}

// DefaultSeverityMappingConfig returns IncidentIQ's default severity policy.
func DefaultSeverityMappingConfig() SeverityMappingConfig {
	return SeverityMappingConfig{
		RuleOverrides: map[string]string{},
		LabelAliases: map[string]string{
			"critical":      SeverityCritical,
			"crit":          SeverityCritical,
			"p1":            SeverityCritical,
			"page":          SeverityCritical,
			"high":          SeverityHigh,
			"error":         SeverityHigh,
			"err":           SeverityHigh,
			"p2":            SeverityHigh,
			"major":         SeverityHigh,
			"medium":        SeverityMedium,
			"warning":       SeverityMedium,
			"warn":          SeverityMedium,
			"moderate":      SeverityMedium,
			"p3":            SeverityMedium,
			"low":           SeverityLow,
			"minor":         SeverityLow,
			"p4":            SeverityLow,
			"info":          SeverityInformational,
			"informational": SeverityInformational,
			"notice":        SeverityInformational,
		},
		DefaultLevel: SeverityMedium,
	}
}

// MapAlertSeverity resolves an incident severity from configured rule overrides,
// normalized alert labels, and optional service tier elevation for critical services.
func MapAlertSeverity(policy SeverityMappingConfig, alertName, rawSeverity, serviceTier string) string {
	if sev, ok := policy.RuleOverrides[strings.TrimSpace(alertName)]; ok && IsValidSeverity(sev) {
		return strings.ToLower(strings.TrimSpace(sev))
	}

	mapped := ""
	key := strings.ToLower(strings.TrimSpace(rawSeverity))
	if policy.LabelAliases != nil {
		if v, ok := policy.LabelAliases[key]; ok && IsValidSeverity(v) {
			mapped = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if mapped == "" {
		if IsValidSeverity(key) {
			mapped = key
		} else if IsValidSeverity(policy.DefaultLevel) {
			mapped = strings.ToLower(strings.TrimSpace(policy.DefaultLevel))
		} else {
			mapped = NormalizeSeverity(rawSeverity)
		}
	}

	// Never escalate informational signals, but ensure high alerts on critical-tier
	// services are surfaced conservatively as configured by operators if unset.
	if rawSeverity == "" && strings.EqualFold(strings.TrimSpace(serviceTier), "critical") && SeverityRank(mapped) < SeverityRank(SeverityHigh) {
		return SeverityHigh
	}
	return mapped
}

// UpdateIncidentParams updates editable incident attributes and optionally transitions status.
type UpdateIncidentParams struct {
	Title       *string
	Description *string
	Severity    *string
	Status      *string
	Reason      string
}

// WorkflowService orchestrates validated, audited incident lifecycle transitions and responder actions.
type WorkflowService struct {
	pool   *pgxpool.Pool
	repo   *Repository
	svcs   *services.Repository
	orgs   *organizations.Repository
	audit  *audit.Repository
	logger *slog.Logger
}

// NewWorkflowService constructs a WorkflowService backed by PostgreSQL repositories.
func NewWorkflowService(
	pool *pgxpool.Pool,
	repo *Repository,
	svcs *services.Repository,
	orgs *organizations.Repository,
	auditRepo *audit.Repository,
	logger *slog.Logger,
) *WorkflowService {
	if logger == nil {
		logger = slog.Default()
	}
	return &WorkflowService{
		pool:   pool,
		repo:   repo,
		svcs:   svcs,
		orgs:   orgs,
		audit:  auditRepo,
		logger: logger,
	}
}

// TransitionStatus validates and applies an incident lifecycle state change with timeline and audit entries.
func (w *WorkflowService) TransitionStatus(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	targetStatus, reason, requestID string,
) (Incident, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return Incident{}, errors.New("incident workflow service unavailable")
	}

	target := strings.ToLower(strings.TrimSpace(targetStatus))
	if !IsValidStatus(target) {
		return Incident{}, fmt.Errorf("%w: %q", ErrInvalidStatus, targetStatus)
	}
	cleanReason := security.RedactText(strings.TrimSpace(reason))
	if target == StatusOpen && cleanReason == "" {
		return Incident{}, fmt.Errorf("%w: reopen requires a reason", ErrEmptyReason)
	}

	var updated Incident
	err := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		inc, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID)
		if err != nil {
			return err
		}
		if err := ValidateTransition(inc.Status, target); err != nil {
			return err
		}

		updated, err = w.applyStatusTransitionTx(ctx, tx, orgID, inc, target, &actorUserID, cleanReason, requestID)
		return err
	})
	if err != nil {
		return Incident{}, err
	}
	return updated, nil
}

// UpdateDetails updates incident title, description, severity, and optional validated status transition atomically.
func (w *WorkflowService) UpdateDetails(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	params UpdateIncidentParams,
	requestID string,
) (Incident, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return Incident{}, errors.New("incident workflow service unavailable")
	}

	if params.Severity != nil && !IsValidSeverity(*params.Severity) {
		return Incident{}, fmt.Errorf("%w: %q", ErrInvalidSeverity, *params.Severity)
	}
	if params.Status != nil && !IsValidStatus(*params.Status) {
		return Incident{}, fmt.Errorf("%w: %q", ErrInvalidStatus, *params.Status)
	}

	var updated Incident
	err := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		inc, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID)
		if err != nil {
			return err
		}

		changed := false
		title := inc.Title
		if params.Title != nil {
			t := strings.TrimSpace(*params.Title)
			if t == "" {
				return fmt.Errorf("%w: title cannot be empty", ErrEmptyReason)
			}
			if t != inc.Title {
				title = t
				changed = true
			}
		}
		desc := inc.Description
		if params.Description != nil {
			d := security.RedactText(strings.TrimSpace(*params.Description))
			if d != inc.Description {
				desc = d
				changed = true
			}
		}
		prevSeverity := inc.Severity
		severity := inc.Severity
		if params.Severity != nil {
			s := strings.ToLower(strings.TrimSpace(*params.Severity))
			if s != inc.Severity {
				severity = s
				changed = true
			}
		}

		if changed {
			row := tx.QueryRow(ctx, `
				UPDATE incidents
				SET title = $1,
				    description = $2,
				    severity = $3,
				    updated_at = NOW()
				WHERE organization_id = $4 AND id = $5
				RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
				          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
			`, title, desc, severity, orgID, incidentID)
			inc, err = scanIncidentRow(row)
			if err != nil {
				return fmt.Errorf("update incident details: %w", err)
			}

			meta := map[string]any{
				"previous_severity": prevSeverity,
				"new_severity":      inc.Severity,
			}
			if _, err := w.repo.AppendTimelineEventTx(ctx, tx, orgID, incidentID, &actorUserID, "user", "incident.updated",
				fmt.Sprintf("Incident updated (severity=%s)", inc.Severity), requestID, meta); err != nil {
				return err
			}
			if w.audit != nil {
				if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
					OrganizationID: orgID,
					ActorUserID:    &actorUserID,
					ActorType:      "user",
					Action:         "incident.updated",
					ResourceType:   "incident",
					ResourceID:     inc.ID.String(),
					Outcome:        "success",
					RequestID:      requestID,
					Metadata:       meta,
				}); err != nil {
					return err
				}
			}
		}

		if params.Status != nil {
			target := strings.ToLower(strings.TrimSpace(*params.Status))
			if err := ValidateTransition(inc.Status, target); err != nil {
				return err
			}
			cleanReason := security.RedactText(strings.TrimSpace(params.Reason))
			if target == StatusOpen && cleanReason == "" {
				return fmt.Errorf("%w: reopen requires a reason", ErrEmptyReason)
			}
			inc, err = w.applyStatusTransitionTx(ctx, tx, orgID, inc, target, &actorUserID, cleanReason, requestID)
			if err != nil {
				return err
			}
		}

		updated = inc
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	return updated, nil
}

func (w *WorkflowService) applyStatusTransitionTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID uuid.UUID,
	inc Incident,
	targetStatus string,
	actorUserID *uuid.UUID,
	reason, requestID string,
) (Incident, error) {
	now := time.Now().UTC()
	ackAt := inc.AcknowledgedAt
	resolvedAt := inc.ResolvedAt
	closedAt := inc.ClosedAt

	switch targetStatus {
	case StatusAcknowledged:
		if ackAt == nil {
			ackAt = &now
		}
	case StatusResolved:
		resolvedAt = &now
	case StatusClosed:
		if resolvedAt == nil {
			resolvedAt = &now
		}
		closedAt = &now
	case StatusOpen:
		// Reopen clears resolved_at so active metrics and reopen rules reflect live open state.
		resolvedAt = nil
		closedAt = nil
	}

	row := tx.QueryRow(ctx, `
		UPDATE incidents
		SET status = $1,
		    acknowledged_at = $2,
		    resolved_at = $3,
		    closed_at = $4,
		    updated_at = NOW()
		WHERE organization_id = $5 AND id = $6
		RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
		          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
	`, targetStatus, ackAt, resolvedAt, closedAt, orgID, inc.ID)
	updated, err := scanIncidentRow(row)
	if err != nil {
		return Incident{}, fmt.Errorf("transition incident status: %w", err)
	}

	actorType := "system"
	if actorUserID != nil {
		actorType = "user"
	}

	summary := fmt.Sprintf("Status changed from %s to %s", inc.Status, targetStatus)
	if reason != "" {
		summary += ": " + reason
	}

	meta := map[string]any{
		"previous_status": inc.Status,
		"new_status":      targetStatus,
	}
	if reason != "" {
		meta["reason"] = reason
	}

	eventType := "incident." + targetStatus
	if targetStatus == StatusOpen && inc.Status == StatusResolved {
		eventType = "incident.reopened"
	}

	if _, err := w.repo.AppendTimelineEventTx(ctx, tx, orgID, inc.ID, actorUserID, actorType, eventType, summary, requestID, meta); err != nil {
		return Incident{}, err
	}

	if w.audit != nil {
		if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
			OrganizationID: orgID,
			ActorUserID:    actorUserID,
			ActorType:      actorType,
			Action:         eventType,
			ResourceType:   "incident",
			ResourceID:     inc.ID.String(),
			Outcome:        "success",
			RequestID:      requestID,
			Metadata:       meta,
		}); err != nil {
			return Incident{}, err
		}
	}

	return updated, nil
}
