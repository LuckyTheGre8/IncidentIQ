package incidents

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AssignParams configures responder assignment and/or owning service updates.
type AssignParams struct {
	AssigneeUserID *uuid.UUID
	ClearAssignee  bool
	ServiceID      *uuid.UUID
	ClearService   bool
	Reason         string
}

// Acknowledge transitions an open incident to acknowledged, recording responder attribution
// and defaulting an unassigned incident's assignee to actorUserID.
func (w *WorkflowService) Acknowledge(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	comment, requestID string,
) (Incident, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return Incident{}, errors.New("incident workflow service unavailable")
	}
	cleanComment := security.RedactText(strings.TrimSpace(comment))

	var updated Incident
	err := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		inc, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID)
		if err != nil {
			return err
		}
		if err := ValidateTransition(inc.Status, StatusAcknowledged); err != nil {
			return err
		}

		now := time.Now().UTC()
		assignee := inc.AssigneeUserID
		if assignee == nil {
			assignee = &actorUserID
		}

		row := tx.QueryRow(ctx, `
			UPDATE incidents
			SET status = $1,
			    acknowledged_at = COALESCE(acknowledged_at, $2),
			    assignee_user_id = $3,
			    updated_at = NOW()
			WHERE organization_id = $4 AND id = $5
			RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
			          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		`, StatusAcknowledged, now, assignee, orgID, incidentID)
		updated, err = scanIncidentRow(row)
		if err != nil {
			return fmt.Errorf("acknowledge incident: %w", err)
		}

		summary := "Incident acknowledged"
		if cleanComment != "" {
			summary += ": " + cleanComment
		}
		meta := map[string]any{
			"previous_status":  inc.Status,
			"new_status":       StatusAcknowledged,
			"assignee_user_id": assignee.String(),
		}
		if cleanComment != "" {
			meta["comment"] = cleanComment
		}
		if _, err := w.repo.AppendTimelineEventTx(ctx, tx, orgID, inc.ID, &actorUserID, "user", "incident.acknowledged", summary, requestID, meta); err != nil {
			return err
		}
		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.acknowledged",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata:       meta,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	return updated, nil
}

// Assign updates incident responder assignment and/or owning service after verifying
// tenant membership and organization service ownership.
func (w *WorkflowService) Assign(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	params AssignParams,
	requestID string,
) (Incident, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return Incident{}, errors.New("incident workflow service unavailable")
	}

	if params.AssigneeUserID != nil && !params.ClearAssignee {
		if w.orgs == nil {
			return Incident{}, errors.New("organization repository unavailable for assignee check")
		}
		member, err := w.orgs.GetMembership(ctx, orgID, *params.AssigneeUserID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return Incident{}, ErrInvalidAssignee
			}
			return Incident{}, fmt.Errorf("verify assignee membership: %w", err)
		}
		if member.Status != "active" {
			return Incident{}, ErrInvalidAssignee
		}
	}

	if params.ServiceID != nil && !params.ClearService {
		if w.svcs == nil {
			return Incident{}, errors.New("services repository unavailable for service ownership check")
		}
		if _, err := w.svcs.GetServiceByID(ctx, orgID, *params.ServiceID); err != nil {
			return Incident{}, err
		}
	}

	cleanReason := security.RedactText(strings.TrimSpace(params.Reason))

	var updated Incident
	err := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		inc, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID)
		if err != nil {
			return err
		}
		if inc.Status == StatusClosed {
			return fmt.Errorf("%w: cannot reassign or transfer ownership on a closed incident", ErrInvalidTransition)
		}

		nextAssignee := inc.AssigneeUserID
		if params.ClearAssignee {
			nextAssignee = nil
		} else if params.AssigneeUserID != nil {
			id := *params.AssigneeUserID
			nextAssignee = &id
		}

		nextService := inc.ServiceID
		if params.ClearService {
			nextService = nil
		} else if params.ServiceID != nil {
			id := *params.ServiceID
			nextService = &id
		}

		row := tx.QueryRow(ctx, `
			UPDATE incidents
			SET assignee_user_id = $1,
			    service_id = $2,
			    updated_at = NOW()
			WHERE organization_id = $3 AND id = $4
			RETURNING id, organization_id, service_id, incident_number, title, description, status, severity,
			          assignee_user_id, opened_at, acknowledged_at, resolved_at, closed_at, created_at, updated_at
		`, nextAssignee, nextService, orgID, incidentID)
		updated, err = scanIncidentRow(row)
		if err != nil {
			return fmt.Errorf("assign incident ownership: %w", err)
		}

		meta := map[string]any{
			"previous_assignee_user_id": uuidPtrString(inc.AssigneeUserID),
			"new_assignee_user_id":      uuidPtrString(updated.AssigneeUserID),
			"previous_service_id":       uuidPtrString(inc.ServiceID),
			"new_service_id":            uuidPtrString(updated.ServiceID),
		}
		if cleanReason != "" {
			meta["reason"] = cleanReason
		}

		summary := "Incident ownership updated"
		if cleanReason != "" {
			summary += ": " + cleanReason
		}

		if _, err := w.repo.AppendTimelineEventTx(ctx, tx, orgID, inc.ID, &actorUserID, "user", "incident.assigned", summary, requestID, meta); err != nil {
			return err
		}
		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.assigned",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata:       meta,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Incident{}, err
	}
	return updated, nil
}

const maxCommentLen = 4000

// AddComment appends an audited responder comment to an incident's timeline within orgID.
func (w *WorkflowService) AddComment(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	comment, requestID string,
) (TimelineEvent, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return TimelineEvent{}, errors.New("incident workflow service unavailable")
	}
	clean := security.RedactText(strings.TrimSpace(comment))
	if clean == "" {
		return TimelineEvent{}, fmt.Errorf("%w: comment is required", ErrEmptyReason)
	}
	if len(clean) > maxCommentLen {
		clean = clean[:maxCommentLen]
	}

	var ev TimelineEvent
	err := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		inc, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID)
		if err != nil {
			return err
		}
		ev, err = w.repo.AppendTimelineEventTx(ctx, tx, orgID, inc.ID, &actorUserID, "user", "incident.comment", clean, requestID, nil)
		if err != nil {
			return err
		}
		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.commented",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata:       map[string]any{"timeline_event_id": ev.ID.String()},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return TimelineEvent{}, err
	}
	return ev, nil
}

// ListTimeline loads an incident's chronological timeline strictly scoped to orgID.
func (w *WorkflowService) ListTimeline(ctx context.Context, orgID, incidentID uuid.UUID) ([]TimelineEvent, error) {
	if w == nil || w.repo == nil {
		return nil, errors.New("incident workflow service unavailable")
	}
	if _, err := w.repo.GetIncidentByID(ctx, orgID, incidentID); err != nil {
		return nil, err
	}
	return w.repo.ListTimelineEvents(ctx, orgID, incidentID)
}

// Investigate transitions an open or acknowledged incident into investigating.
func (w *WorkflowService) Investigate(ctx context.Context, orgID, incidentID, actorUserID uuid.UUID, note, requestID string) (Incident, error) {
	return w.TransitionStatus(ctx, orgID, incidentID, actorUserID, StatusInvestigating, note, requestID)
}

// Resolve transitions an open, acknowledged, or investigating incident into resolved.
func (w *WorkflowService) Resolve(ctx context.Context, orgID, incidentID, actorUserID uuid.UUID, summary, requestID string) (Incident, error) {
	return w.TransitionStatus(ctx, orgID, incidentID, actorUserID, StatusResolved, summary, requestID)
}

// Reopen transitions a resolved incident back to open, requiring a non-empty reason.
func (w *WorkflowService) Reopen(ctx context.Context, orgID, incidentID, actorUserID uuid.UUID, reason, requestID string) (Incident, error) {
	return w.TransitionStatus(ctx, orgID, incidentID, actorUserID, StatusOpen, reason, requestID)
}

// Close transitions a resolved incident into terminal closed state.
func (w *WorkflowService) Close(ctx context.Context, orgID, incidentID, actorUserID uuid.UUID, reason, requestID string) (Incident, error) {
	return w.TransitionStatus(ctx, orgID, incidentID, actorUserID, StatusClosed, reason, requestID)
}

func uuidPtrString(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}
