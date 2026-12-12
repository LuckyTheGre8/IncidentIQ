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

var (
	// ErrInvalidActionItem indicates invalid parameters on an incident action item.
	ErrInvalidActionItem = errors.New("invalid incident action item")
)

const (
	ActionItemStatusOpen       = "open"
	ActionItemStatusInProgress = "in_progress"
	ActionItemStatusDone       = "done"
	ActionItemStatusWontDo     = "wont_do"
)

// ActionItem tracks a concrete follow-up or remediation task tied to an incident.
type ActionItem struct {
	ID              uuid.UUID  `json:"id"`
	OrganizationID  uuid.UUID  `json:"organization_id"`
	IncidentID      uuid.UUID  `json:"incident_id"`
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	Status          string     `json:"status"`
	Priority        string     `json:"priority"`
	AssigneeUserID  *uuid.UUID `json:"assignee_user_id,omitempty"`
	DueAt           *time.Time `json:"due_at,omitempty"`
	CreatedByUserID *uuid.UUID `json:"created_by_user_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// CreateActionItemParams defines input for creating an incident action item.
type CreateActionItemParams struct {
	Title          string
	Description    string
	Priority       string
	AssigneeUserID *uuid.UUID
	DueAt          *time.Time
}

// UpdateActionItemParams defines mutable fields for an action item update.
type UpdateActionItemParams struct {
	Title          *string
	Description    *string
	Status         *string
	Priority       *string
	AssigneeUserID *uuid.UUID
	ClearAssignee  bool
	DueAt          *time.Time
	ClearDueAt     bool
}

func isValidActionItemStatus(s string) bool {
	switch s {
	case ActionItemStatusOpen, ActionItemStatusInProgress, ActionItemStatusDone, ActionItemStatusWontDo:
		return true
	default:
		return false
	}
}

func isValidActionItemPriority(p string) bool {
	switch p {
	case "p1", "p2", "p3":
		return true
	default:
		return false
	}
}

func (w *WorkflowService) verifyActiveAssignee(ctx context.Context, orgID, userID uuid.UUID) error {
	if w.orgs == nil {
		return errors.New("organization repository unavailable for assignee check")
	}
	member, err := w.orgs.GetMembership(ctx, orgID, userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return ErrInvalidAssignee
		}
		return fmt.Errorf("verify assignee membership: %w", err)
	}
	if member.Status != "active" {
		return ErrInvalidAssignee
	}
	return nil
}

// CreateActionItem creates an auditable action item on a tenant incident and records timeline history.
func (w *WorkflowService) CreateActionItem(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	params CreateActionItemParams,
	requestID string,
) (ActionItem, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return ActionItem{}, errors.New("incident workflow service unavailable")
	}
	title := security.RedactText(strings.TrimSpace(params.Title))
	if title == "" || len(title) > 300 {
		return ActionItem{}, fmt.Errorf("%w: title is required (max 300 chars)", ErrInvalidActionItem)
	}
	description := security.RedactText(strings.TrimSpace(params.Description))
	priority := strings.ToLower(strings.TrimSpace(params.Priority))
	if priority == "" {
		priority = "p2"
	}
	if !isValidActionItemPriority(priority) {
		return ActionItem{}, fmt.Errorf("%w: priority must be p1, p2, or p3", ErrInvalidActionItem)
	}
	if params.AssigneeUserID != nil {
		if err := w.verifyActiveAssignee(ctx, orgID, *params.AssigneeUserID); err != nil {
			return ActionItem{}, err
		}
	}

	var created ActionItem
	txErr := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		if _, err := w.repo.GetIncidentForUpdateTx(ctx, tx, orgID, incidentID); err != nil {
			return err
		}
		var dueAt any
		if params.DueAt != nil {
			dueAt = params.DueAt.UTC()
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO incident_action_items (
				organization_id, incident_id, title, description, status, priority,
				assignee_user_id, due_at, created_by_user_id
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id, organization_id, incident_id, title, description, status, priority,
			          assignee_user_id, due_at, created_by_user_id, created_at, updated_at
		`, orgID, incidentID, title, description, ActionItemStatusOpen, priority,
			params.AssigneeUserID, dueAt, actorUserID,
		).Scan(
			&created.ID, &created.OrganizationID, &created.IncidentID, &created.Title, &created.Description,
			&created.Status, &created.Priority, &created.AssigneeUserID, &created.DueAt,
			&created.CreatedByUserID, &created.CreatedAt, &created.UpdatedAt,
		)
		if err != nil {
			return err
		}

		meta := map[string]any{
			"action_item_id": created.ID.String(),
			"priority":       created.Priority,
		}
		if created.AssigneeUserID != nil {
			meta["assignee_user_id"] = created.AssigneeUserID.String()
		}
		if _, err := w.repo.AppendTimelineEventTx(
			ctx, tx, orgID, incidentID, &actorUserID, "user", "action_item_created",
			fmt.Sprintf("Created action item (%s): %s", created.Priority, created.Title),
			requestID, meta,
		); err != nil {
			return err
		}

		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.action_item.created",
				ResourceType:   "incident_action_item",
				ResourceID:     created.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata: map[string]any{
					"incident_id": incidentID.String(),
					"priority":    created.Priority,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		return ActionItem{}, txErr
	}
	return created, nil
}

// ListActionItems returns action items belonging to a tenant incident.
func (w *WorkflowService) ListActionItems(ctx context.Context, orgID, incidentID uuid.UUID) ([]ActionItem, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return nil, errors.New("incident workflow service unavailable")
	}
	if _, err := w.repo.GetIncidentByID(ctx, orgID, incidentID); err != nil {
		return nil, err
	}
	rows, err := w.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, title, description, status, priority,
		       assignee_user_id, due_at, created_by_user_id, created_at, updated_at
		FROM incident_action_items
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY created_at ASC, id ASC
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list action items: %w", err)
	}
	defer rows.Close()

	items := make([]ActionItem, 0)
	for rows.Next() {
		var item ActionItem
		if err := rows.Scan(
			&item.ID, &item.OrganizationID, &item.IncidentID, &item.Title, &item.Description,
			&item.Status, &item.Priority, &item.AssigneeUserID, &item.DueAt,
			&item.CreatedByUserID, &item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan action item: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// UpdateActionItem updates status, assignee, priority, due date, or wording on an incident action item.
func (w *WorkflowService) UpdateActionItem(
	ctx context.Context,
	orgID, incidentID, itemID, actorUserID uuid.UUID,
	params UpdateActionItemParams,
	requestID string,
) (ActionItem, error) {
	if w == nil || w.pool == nil || w.repo == nil {
		return ActionItem{}, errors.New("incident workflow service unavailable")
	}
	if params.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*params.Status))
		if !isValidActionItemStatus(s) {
			return ActionItem{}, fmt.Errorf("%w: status must be open, in_progress, done, or wont_do", ErrInvalidActionItem)
		}
		params.Status = &s
	}
	if params.Priority != nil {
		p := strings.ToLower(strings.TrimSpace(*params.Priority))
		if !isValidActionItemPriority(p) {
			return ActionItem{}, fmt.Errorf("%w: priority must be p1, p2, or p3", ErrInvalidActionItem)
		}
		params.Priority = &p
	}
	if params.Title != nil {
		t := security.RedactText(strings.TrimSpace(*params.Title))
		if t == "" || len(t) > 300 {
			return ActionItem{}, fmt.Errorf("%w: title is required (max 300 chars)", ErrInvalidActionItem)
		}
		params.Title = &t
	}
	if params.Description != nil {
		d := security.RedactText(strings.TrimSpace(*params.Description))
		params.Description = &d
	}
	if params.AssigneeUserID != nil && !params.ClearAssignee {
		if err := w.verifyActiveAssignee(ctx, orgID, *params.AssigneeUserID); err != nil {
			return ActionItem{}, err
		}
	}

	var updated ActionItem
	txErr := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		var cur ActionItem
		err := tx.QueryRow(ctx, `
			SELECT id, organization_id, incident_id, title, description, status, priority,
			       assignee_user_id, due_at, created_by_user_id, created_at, updated_at
			FROM incident_action_items
			WHERE organization_id = $1 AND incident_id = $2 AND id = $3
			FOR UPDATE
		`, orgID, incidentID, itemID).Scan(
			&cur.ID, &cur.OrganizationID, &cur.IncidentID, &cur.Title, &cur.Description,
			&cur.Status, &cur.Priority, &cur.AssigneeUserID, &cur.DueAt,
			&cur.CreatedByUserID, &cur.CreatedAt, &cur.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return database.ErrNotFound
			}
			return err
		}

		nextTitle := cur.Title
		if params.Title != nil {
			nextTitle = *params.Title
		}
		nextDesc := cur.Description
		if params.Description != nil {
			nextDesc = *params.Description
		}
		nextStatus := cur.Status
		if params.Status != nil {
			nextStatus = *params.Status
		}
		nextPriority := cur.Priority
		if params.Priority != nil {
			nextPriority = *params.Priority
		}
		nextAssignee := cur.AssigneeUserID
		if params.ClearAssignee {
			nextAssignee = nil
		} else if params.AssigneeUserID != nil {
			nextAssignee = params.AssigneeUserID
		}
		nextDueAt := cur.DueAt
		if params.ClearDueAt {
			nextDueAt = nil
		} else if params.DueAt != nil {
			utc := params.DueAt.UTC()
			nextDueAt = &utc
		}

		err = tx.QueryRow(ctx, `
			UPDATE incident_action_items
			SET title = $4,
			    description = $5,
			    status = $6,
			    priority = $7,
			    assignee_user_id = $8,
			    due_at = $9,
			    updated_at = NOW()
			WHERE organization_id = $1 AND incident_id = $2 AND id = $3
			RETURNING id, organization_id, incident_id, title, description, status, priority,
			          assignee_user_id, due_at, created_by_user_id, created_at, updated_at
		`, orgID, incidentID, itemID, nextTitle, nextDesc, nextStatus, nextPriority, nextAssignee, nextDueAt).Scan(
			&updated.ID, &updated.OrganizationID, &updated.IncidentID, &updated.Title, &updated.Description,
			&updated.Status, &updated.Priority, &updated.AssigneeUserID, &updated.DueAt,
			&updated.CreatedByUserID, &updated.CreatedAt, &updated.UpdatedAt,
		)
		if err != nil {
			return err
		}

		if _, err := w.repo.AppendTimelineEventTx(
			ctx, tx, orgID, incidentID, &actorUserID, "user", "action_item_updated",
			fmt.Sprintf("Updated action item %q (status=%s, priority=%s)", updated.Title, updated.Status, updated.Priority),
			requestID, map[string]any{
				"action_item_id":  updated.ID.String(),
				"previous_status": cur.Status,
				"new_status":      updated.Status,
				"priority":        updated.Priority,
			},
		); err != nil {
			return err
		}

		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.action_item.updated",
				ResourceType:   "incident_action_item",
				ResourceID:     updated.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata: map[string]any{
					"incident_id":     incidentID.String(),
					"previous_status": cur.Status,
					"new_status":      updated.Status,
				},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		return ActionItem{}, txErr
	}
	return updated, nil
}
