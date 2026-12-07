package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	StatusCompleted   = "completed"
	StatusUnavailable = "unavailable"
	StatusFailed      = "failed"
)

// Investigation represents a persisted AI investigation attempt (completed, unavailable, or failed).
type Investigation struct {
	ID                uuid.UUID            `json:"id"`
	OrganizationID    uuid.UUID            `json:"organization_id"`
	IncidentID        uuid.UUID            `json:"incident_id"`
	Status            string               `json:"status"`
	AdvisoryOnly      bool                 `json:"advisory_only"`
	Provider          string               `json:"provider,omitempty"`
	Model             string               `json:"model,omitempty"`
	PromptVersion     string               `json:"prompt_version"`
	SchemaVersion     string               `json:"schema_version"`
	ConfidenceBand    string               `json:"confidence_band"`
	Summary           string               `json:"summary,omitempty"`
	Report            *InvestigationReport `json:"report,omitempty"`
	ErrorMessage      string               `json:"error_message,omitempty"`
	EvidenceCount     int                  `json:"evidence_count"`
	PackageTruncated  bool                 `json:"package_truncated"`
	RequestedByUserID *uuid.UUID           `json:"requested_by_user_id,omitempty"`
	RequestID         string               `json:"request_id,omitempty"`
	CreatedAt         time.Time            `json:"created_at"`
	CompletedAt       time.Time            `json:"completed_at"`
}

// InvestigationService coordinates bounded package building, AI invocation, and durable persistence.
type InvestigationService struct {
	pool    *pgxpool.Pool
	builder *PackageBuilder
	client  *Client
	incRepo *incidents.Repository
	audit   *audit.Repository
	logger  *slog.Logger
}

// NewInvestigationService creates a new AI investigation service.
func NewInvestigationService(
	pool *pgxpool.Pool,
	builder *PackageBuilder,
	client *Client,
	incRepo *incidents.Repository,
	auditRepo *audit.Repository,
	logger *slog.Logger,
) *InvestigationService {
	if logger == nil {
		logger = slog.Default()
	}
	return &InvestigationService{
		pool:    pool,
		builder: builder,
		client:  client,
		incRepo: incRepo,
		audit:   auditRepo,
		logger:  logger,
	}
}

// RunInvestigation builds a bounded evidence package, queries the AI service, and persists the outcome.
// Provider timeouts or unavailability persist an 'unavailable' record without losing the incident.
func (s *InvestigationService) RunInvestigation(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	requestID string,
) (Investigation, error) {
	pkg, err := s.builder.Build(ctx, orgID, incidentID)
	if err != nil {
		return Investigation{}, err
	}

	report, callErr := s.client.Investigate(ctx, pkg)

	invStatus := StatusCompleted
	var errMsg string
	reportJSON := []byte("{}")
	provider := ""
	model := ""
	promptVersion := "v1"
	schemaVersion := "v1"
	confidenceBand := "low"
	summary := ""
	var parsedReport *InvestigationReport

	if callErr != nil {
		if errors.Is(callErr, ErrAIUnavailable) {
			invStatus = StatusUnavailable
		} else {
			invStatus = StatusFailed
		}
		errMsg = truncateString(security.RedactText(callErr.Error()), 1000)
	} else {
		raw, mErr := json.Marshal(report)
		if mErr != nil {
			invStatus = StatusFailed
			errMsg = fmt.Sprintf("marshal investigation report: %v", mErr)
		} else {
			reportJSON = raw
			provider = report.Provider
			model = report.Model
			promptVersion = report.PromptVersion
			schemaVersion = report.SchemaVersion
			confidenceBand = report.ConfidenceBand
			summary = report.Summary
			reportCopy := report
			parsedReport = &reportCopy
		}
	}

	var persisted Investigation
	txErr := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO incident_investigations (
				organization_id, incident_id, status, advisory_only,
				provider, model, prompt_version, schema_version,
				confidence_band, summary, report, error_message,
				evidence_count, package_truncated, requested_by_user_id, request_id
			)
			VALUES ($1,$2,$3,TRUE,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			RETURNING id, organization_id, incident_id, status, advisory_only,
				provider, model, prompt_version, schema_version,
				confidence_band, summary, error_message,
				evidence_count, package_truncated, requested_by_user_id, request_id,
				created_at, completed_at
		`,
			orgID, incidentID, invStatus,
			provider, model, promptVersion, schemaVersion,
			confidenceBand, summary, reportJSON, errMsg,
			len(pkg.EvidenceItems), pkg.PackageTruncated, actorUserID, requestID,
		)
		if err := row.Scan(
			&persisted.ID, &persisted.OrganizationID, &persisted.IncidentID, &persisted.Status, &persisted.AdvisoryOnly,
			&persisted.Provider, &persisted.Model, &persisted.PromptVersion, &persisted.SchemaVersion,
			&persisted.ConfidenceBand, &persisted.Summary, &persisted.ErrorMessage,
			&persisted.EvidenceCount, &persisted.PackageTruncated, &persisted.RequestedByUserID, &persisted.RequestID,
			&persisted.CreatedAt, &persisted.CompletedAt,
		); err != nil {
			return fmt.Errorf("insert incident investigation: %w", err)
		}
		persisted.Report = parsedReport

		tlSummary := fmt.Sprintf("AI investigation %s (provider=%s, evidence=%d)", invStatus, provider, len(pkg.EvidenceItems))
		if invStatus != StatusCompleted {
			tlSummary = fmt.Sprintf("AI investigation %s: %s", invStatus, errMsg)
		}
		if _, err := s.incRepo.AppendTimelineEventTx(
			ctx, tx, orgID, incidentID, &actorUserID, "user", "ai_investigation",
			tlSummary, requestID, map[string]any{
				"investigation_id": persisted.ID.String(),
				"status":           invStatus,
				"advisory_only":    true,
			},
		); err != nil {
			return fmt.Errorf("append investigation timeline event: %w", err)
		}

		if s.audit != nil {
			auditOutcome := "success"
			if invStatus != StatusCompleted {
				auditOutcome = "failure"
			}
			if _, err := s.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.ai_investigation",
				ResourceType:   "incident_investigation",
				ResourceID:     persisted.ID.String(),
				Outcome:        auditOutcome,
				RequestID:      requestID,
				Metadata: map[string]any{
					"incident_id":   incidentID.String(),
					"status":        invStatus,
					"advisory_only": true,
					"provider":      provider,
				},
			}); err != nil {
				return fmt.Errorf("record investigation audit event: %w", err)
			}
		}
		return nil
	})
	if txErr != nil {
		s.logger.Error("persist incident investigation failed", "incident_id", incidentID, "error", txErr)
		return Investigation{}, txErr
	}
	return persisted, nil
}

// ListInvestigations returns tenant-scoped investigations for an incident ordered newest-first.
func (s *InvestigationService) ListInvestigations(ctx context.Context, orgID, incidentID uuid.UUID) ([]Investigation, error) {
	if _, err := s.incRepo.GetIncidentByID(ctx, orgID, incidentID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, status, advisory_only,
			provider, model, prompt_version, schema_version,
			confidence_band, summary, report, error_message,
			evidence_count, package_truncated, requested_by_user_id, request_id,
			created_at, completed_at
		FROM incident_investigations
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY created_at DESC
		LIMIT 20
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list incident investigations: %w", err)
	}
	defer rows.Close()

	out := make([]Investigation, 0)
	for rows.Next() {
		inv, err := scanInvestigation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate incident investigations: %w", err)
	}
	return out, nil
}

// GetInvestigation loads a single tenant-scoped investigation by ID.
func (s *InvestigationService) GetInvestigation(ctx context.Context, orgID, incidentID, investigationID uuid.UUID) (Investigation, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, organization_id, incident_id, status, advisory_only,
			provider, model, prompt_version, schema_version,
			confidence_band, summary, report, error_message,
			evidence_count, package_truncated, requested_by_user_id, request_id,
			created_at, completed_at
		FROM incident_investigations
		WHERE organization_id = $1 AND incident_id = $2 AND id = $3
	`, orgID, incidentID, investigationID)

	inv, err := scanInvestigation(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Investigation{}, database.ErrNotFound
		}
		return Investigation{}, err
	}
	return inv, nil
}

func scanInvestigation(row pgx.Row) (Investigation, error) {
	var inv Investigation
	var reportRaw []byte
	if err := row.Scan(
		&inv.ID, &inv.OrganizationID, &inv.IncidentID, &inv.Status, &inv.AdvisoryOnly,
		&inv.Provider, &inv.Model, &inv.PromptVersion, &inv.SchemaVersion,
		&inv.ConfidenceBand, &inv.Summary, &reportRaw, &inv.ErrorMessage,
		&inv.EvidenceCount, &inv.PackageTruncated, &inv.RequestedByUserID, &inv.RequestID,
		&inv.CreatedAt, &inv.CompletedAt,
	); err != nil {
		return Investigation{}, err
	}
	if len(reportRaw) > 0 && string(reportRaw) != "{}" {
		var rep InvestigationReport
		if err := json.Unmarshal(reportRaw, &rep); err == nil && rep.SchemaVersion != "" {
			inv.Report = &rep
		}
	}
	return inv, nil
}
