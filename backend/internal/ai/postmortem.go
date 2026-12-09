package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Postmortem represents a persisted, human-reviewable incident postmortem draft.
type Postmortem struct {
	ID                       uuid.UUID  `json:"id"`
	OrganizationID           uuid.UUID  `json:"organization_id"`
	IncidentID               uuid.UUID  `json:"incident_id"`
	Status                   string     `json:"status"`
	AdvisoryOnly             bool       `json:"advisory_only"`
	HumanReviewRequired      bool       `json:"human_review_required"`
	SchemaVersion            string     `json:"schema_version"`
	Title                    string     `json:"title"`
	ImpactSummary            string     `json:"impact_summary"`
	ConfirmedFacts           []string   `json:"confirmed_facts"`
	TimelineSummary          []string   `json:"timeline_summary"`
	HypothesesAndUncertainty []string   `json:"hypotheses_and_uncertainty"`
	ActionItems              []string   `json:"action_items"`
	MissingEvidence          []string   `json:"missing_evidence"`
	Limitations              []string   `json:"limitations"`
	MarkdownDraft            string     `json:"markdown_draft"`
	RequestedByUserID        *uuid.UUID `json:"requested_by_user_id,omitempty"`
	RequestID                string     `json:"request_id,omitempty"`
	CreatedAt                time.Time  `json:"created_at"`
	UpdatedAt                time.Time  `json:"updated_at"`
}

// DraftPostmortem generates and persists a human-reviewable postmortem draft for an incident.
func (s *InvestigationService) DraftPostmortem(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	requestID string,
) (Postmortem, error) {
	pkg, err := s.builder.Build(ctx, orgID, incidentID)
	if err != nil {
		return Postmortem{}, err
	}

	var latestReport *InvestigationReport
	if existing, err := s.ListInvestigations(ctx, orgID, incidentID); err == nil {
		for _, inv := range existing {
			if inv.Status == StatusCompleted && inv.Report != nil {
				latestReport = inv.Report
				break
			}
		}
	}

	draft, err := s.client.DraftPostmortem(ctx, PostmortemDraftRequest{
		Package:             pkg,
		InvestigationReport: latestReport,
	})
	if err != nil {
		return Postmortem{}, err
	}

	factsJSON, _ := json.Marshal(nonNilStrings(draft.ConfirmedFacts))
	timelineJSON, _ := json.Marshal(nonNilStrings(draft.TimelineSummary))
	hypothesesJSON, _ := json.Marshal(nonNilStrings(draft.HypothesesAndUncertainty))
	actionsJSON, _ := json.Marshal(nonNilStrings(draft.ActionItems))
	missingJSON, _ := json.Marshal(nonNilStrings(draft.MissingEvidence))
	limitsJSON, _ := json.Marshal(nonNilStrings(draft.Limitations))

	var persisted Postmortem
	txErr := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO incident_postmortems (
				organization_id, incident_id, status, advisory_only, human_review_required,
				schema_version, title, impact_summary, confirmed_facts, timeline_summary,
				hypotheses_and_uncertainty, action_items, missing_evidence, limitations,
				markdown_draft, requested_by_user_id, request_id
			)
			VALUES ($1,$2,'draft',TRUE,TRUE,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
			RETURNING id, organization_id, incident_id, status, advisory_only, human_review_required,
				schema_version, title, impact_summary, confirmed_facts, timeline_summary,
				hypotheses_and_uncertainty, action_items, missing_evidence, limitations,
				markdown_draft, requested_by_user_id, request_id, created_at, updated_at
		`,
			orgID, incidentID, draft.SchemaVersion, draft.Title, draft.ImpactSummary,
			factsJSON, timelineJSON, hypothesesJSON, actionsJSON, missingJSON, limitsJSON,
			draft.MarkdownDraft, actorUserID, requestID,
		)
		var scanErr error
		persisted, scanErr = scanPostmortem(row)
		if scanErr != nil {
			return fmt.Errorf("insert incident postmortem: %w", scanErr)
		}

		if _, err := s.incRepo.AppendTimelineEventTx(
			ctx, tx, orgID, incidentID, &actorUserID, "user", "postmortem_drafted",
			"Generated human-reviewable postmortem draft", requestID,
			map[string]any{"postmortem_id": persisted.ID.String(), "human_review_required": true},
		); err != nil {
			return fmt.Errorf("append postmortem timeline event: %w", err)
		}

		if s.audit != nil {
			if _, err := s.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.postmortem_drafted",
				ResourceType:   "incident_postmortem",
				ResourceID:     persisted.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata: map[string]any{
					"incident_id":           incidentID.String(),
					"human_review_required": true,
				},
			}); err != nil {
				return fmt.Errorf("record postmortem audit event: %w", err)
			}
		}
		return nil
	})
	if txErr != nil {
		return Postmortem{}, txErr
	}
	return persisted, nil
}

// ListPostmortems returns tenant-scoped postmortem drafts for an incident ordered newest-first.
func (s *InvestigationService) ListPostmortems(ctx context.Context, orgID, incidentID uuid.UUID) ([]Postmortem, error) {
	if _, err := s.incRepo.GetIncidentByID(ctx, orgID, incidentID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, status, advisory_only, human_review_required,
			schema_version, title, impact_summary, confirmed_facts, timeline_summary,
			hypotheses_and_uncertainty, action_items, missing_evidence, limitations,
			markdown_draft, requested_by_user_id, request_id, created_at, updated_at
		FROM incident_postmortems
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY created_at DESC
		LIMIT 20
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list incident postmortems: %w", err)
	}
	defer rows.Close()

	out := make([]Postmortem, 0)
	for rows.Next() {
		pm, err := scanPostmortem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate incident postmortems: %w", err)
	}
	return out, nil
}

func scanPostmortem(row pgx.Row) (Postmortem, error) {
	var pm Postmortem
	var factsRaw, timelineRaw, hypsRaw, actionsRaw, missingRaw, limitsRaw []byte
	if err := row.Scan(
		&pm.ID, &pm.OrganizationID, &pm.IncidentID, &pm.Status, &pm.AdvisoryOnly, &pm.HumanReviewRequired,
		&pm.SchemaVersion, &pm.Title, &pm.ImpactSummary, &factsRaw, &timelineRaw,
		&hypsRaw, &actionsRaw, &missingRaw, &limitsRaw,
		&pm.MarkdownDraft, &pm.RequestedByUserID, &pm.RequestID, &pm.CreatedAt, &pm.UpdatedAt,
	); err != nil {
		return Postmortem{}, err
	}
	_ = json.Unmarshal(factsRaw, &pm.ConfirmedFacts)
	_ = json.Unmarshal(timelineRaw, &pm.TimelineSummary)
	_ = json.Unmarshal(hypsRaw, &pm.HypothesesAndUncertainty)
	_ = json.Unmarshal(actionsRaw, &pm.ActionItems)
	_ = json.Unmarshal(missingRaw, &pm.MissingEvidence)
	_ = json.Unmarshal(limitsRaw, &pm.Limitations)
	pm.ConfirmedFacts = nonNilStrings(pm.ConfirmedFacts)
	pm.TimelineSummary = nonNilStrings(pm.TimelineSummary)
	pm.HypothesesAndUncertainty = nonNilStrings(pm.HypothesesAndUncertainty)
	pm.ActionItems = nonNilStrings(pm.ActionItems)
	pm.MissingEvidence = nonNilStrings(pm.MissingEvidence)
	pm.Limitations = nonNilStrings(pm.Limitations)
	return pm, nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
