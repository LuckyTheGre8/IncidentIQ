package incidents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrInvalidTemplate indicates an invalid incident template or unsafe runbook link.
var ErrInvalidTemplate = errors.New("invalid incident template")

// RunbookLink represents a validated external runbook URL attached to an incident template.
type RunbookLink struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// IncidentTemplate defines reusable severity, title prefixes, response checklists, and runbooks.
type IncidentTemplate struct {
	ID                 uuid.UUID     `json:"id"`
	OrganizationID     uuid.UUID     `json:"organization_id"`
	Name               string        `json:"name"`
	Description        string        `json:"description,omitempty"`
	DefaultSeverity    string        `json:"default_severity"`
	DefaultTitlePrefix string        `json:"default_title_prefix,omitempty"`
	Checklist          []string      `json:"checklist"`
	RunbookLinks       []RunbookLink `json:"runbook_links"`
	CreatedByUserID    *uuid.UUID    `json:"created_by_user_id,omitempty"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
}

// CreateTemplateParams validates inputs for creating an incident template.
type CreateTemplateParams struct {
	Name               string
	Description        string
	DefaultSeverity    string
	DefaultTitlePrefix string
	Checklist          []string
	RunbookLinks       []RunbookLink
}

// CreateFromTemplateParams specifies creating an incident using an existing template.
type CreateFromTemplateParams struct {
	TemplateID uuid.UUID
	ServiceID  *uuid.UUID
	Title      string
	Severity   string
}

func validateRunbookURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid runbook URL", ErrInvalidTemplate)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("%w: runbook URL must use http or https scheme", ErrInvalidTemplate)
	}
	return trimmed, nil
}

// CreateTemplate persists a tenant-scoped incident response template.
func (w *WorkflowService) CreateTemplate(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateTemplateParams,
	requestID string,
) (IncidentTemplate, error) {
	name := strings.TrimSpace(params.Name)
	sev := strings.ToLower(strings.TrimSpace(params.DefaultSeverity))
	if name == "" {
		return IncidentTemplate{}, fmt.Errorf("%w: template name is required", ErrInvalidTemplate)
	}
	if sev == "" {
		sev = SeverityMedium
	}
	if !IsValidSeverity(sev) {
		return IncidentTemplate{}, fmt.Errorf("%w: invalid default_severity %q", ErrInvalidTemplate, params.DefaultSeverity)
	}

	checklist := make([]string, 0, len(params.Checklist))
	for _, item := range params.Checklist {
		if clean := strings.TrimSpace(item); clean != "" {
			checklist = append(checklist, clean)
		}
	}
	links := make([]RunbookLink, 0, len(params.RunbookLinks))
	for _, link := range params.RunbookLinks {
		safeURL, err := validateRunbookURL(link.URL)
		if err != nil {
			return IncidentTemplate{}, err
		}
		title := strings.TrimSpace(link.Title)
		if title == "" {
			title = safeURL
		}
		links = append(links, RunbookLink{Title: title, URL: safeURL})
	}

	checklistJSON, _ := json.Marshal(checklist)
	linksJSON, _ := json.Marshal(links)

	var tpl IncidentTemplate
	var rawChecklist, rawLinks []byte
	txErr := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO incident_templates (
				organization_id, name, description, default_severity, default_title_prefix,
				checklist, runbook_links, created_by_user_id
			)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			RETURNING id, organization_id, name, description, default_severity, default_title_prefix,
				checklist, runbook_links, created_by_user_id, created_at, updated_at
		`, orgID, name, strings.TrimSpace(params.Description), sev,
			strings.TrimSpace(params.DefaultTitlePrefix), checklistJSON, linksJSON, actorUserID)

		if err := row.Scan(
			&tpl.ID, &tpl.OrganizationID, &tpl.Name, &tpl.Description, &tpl.DefaultSeverity,
			&tpl.DefaultTitlePrefix, &rawChecklist, &rawLinks, &tpl.CreatedByUserID, &tpl.CreatedAt, &tpl.UpdatedAt,
		); err != nil {
			return database.MapPgError("create incident template", err)
		}
		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.template_created",
				ResourceType:   "incident_template",
				ResourceID:     tpl.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		return IncidentTemplate{}, txErr
	}
	tpl.Checklist = checklist
	tpl.RunbookLinks = links
	return tpl, nil
}

// ListTemplates returns all incident templates for an organization.
func (w *WorkflowService) ListTemplates(ctx context.Context, orgID uuid.UUID) ([]IncidentTemplate, error) {
	rows, err := w.pool.Query(ctx, `
		SELECT id, organization_id, name, description, default_severity, default_title_prefix,
			checklist, runbook_links, created_by_user_id, created_at, updated_at
		FROM incident_templates
		WHERE organization_id = $1
		ORDER BY name ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list incident templates: %w", err)
	}
	defer rows.Close()

	out := make([]IncidentTemplate, 0)
	for rows.Next() {
		var tpl IncidentTemplate
		var rawChecklist, rawLinks []byte
		if err := rows.Scan(
			&tpl.ID, &tpl.OrganizationID, &tpl.Name, &tpl.Description, &tpl.DefaultSeverity,
			&tpl.DefaultTitlePrefix, &rawChecklist, &rawLinks, &tpl.CreatedByUserID, &tpl.CreatedAt, &tpl.UpdatedAt,
		); err != nil {
			return nil, err
		}
		tpl.Checklist = []string{}
		tpl.RunbookLinks = []RunbookLink{}
		_ = json.Unmarshal(rawChecklist, &tpl.Checklist)
		_ = json.Unmarshal(rawLinks, &tpl.RunbookLinks)
		out = append(out, tpl)
	}
	return out, rows.Err()
}

// GetTemplate returns a single tenant-scoped incident template by ID.
func (w *WorkflowService) GetTemplate(ctx context.Context, orgID, tplID uuid.UUID) (IncidentTemplate, error) {
	var tpl IncidentTemplate
	var rawChecklist, rawLinks []byte
	err := w.pool.QueryRow(ctx, `
		SELECT id, organization_id, name, description, default_severity, default_title_prefix,
			checklist, runbook_links, created_by_user_id, created_at, updated_at
		FROM incident_templates
		WHERE organization_id = $1 AND id = $2
	`, orgID, tplID).Scan(
		&tpl.ID, &tpl.OrganizationID, &tpl.Name, &tpl.Description, &tpl.DefaultSeverity,
		&tpl.DefaultTitlePrefix, &rawChecklist, &rawLinks, &tpl.CreatedByUserID, &tpl.CreatedAt, &tpl.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return IncidentTemplate{}, database.ErrNotFound
		}
		return IncidentTemplate{}, err
	}
	tpl.Checklist = []string{}
	tpl.RunbookLinks = []RunbookLink{}
	_ = json.Unmarshal(rawChecklist, &tpl.Checklist)
	_ = json.Unmarshal(rawLinks, &tpl.RunbookLinks)
	return tpl, nil
}

// CreateIncidentFromTemplate instantiates a new incident populated with template defaults, runbooks, and checklist.
func (w *WorkflowService) CreateIncidentFromTemplate(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateFromTemplateParams,
	requestID string,
) (Incident, error) {
	tpl, err := w.GetTemplate(ctx, orgID, params.TemplateID)
	if err != nil {
		return Incident{}, err
	}
	if params.ServiceID != nil && w.svcs != nil {
		if _, err := w.svcs.GetServiceByID(ctx, orgID, *params.ServiceID); err != nil {
			return Incident{}, err
		}
	}

	title := strings.TrimSpace(params.Title)
	if title == "" {
		title = tpl.Name
	}
	if tpl.DefaultTitlePrefix != "" && !strings.HasPrefix(title, tpl.DefaultTitlePrefix) {
		title = tpl.DefaultTitlePrefix + " " + title
	}
	sev := strings.ToLower(strings.TrimSpace(params.Severity))
	if sev == "" {
		sev = tpl.DefaultSeverity
	}
	if !IsValidSeverity(sev) {
		return Incident{}, ErrInvalidSeverity
	}

	var inc Incident
	txErr := database.WithTx(ctx, w.pool, func(tx pgx.Tx) error {
		var cErr error
		inc, cErr = w.repo.CreateIncidentTx(ctx, tx, orgID, CreateIncidentParams{
			ServiceID:   params.ServiceID,
			Title:       title,
			Description: tpl.Description,
			Severity:    sev,
			OpenedAt:    time.Now().UTC(),
		})
		if cErr != nil {
			return cErr
		}
		if _, err := w.repo.AppendTimelineEventTx(
			ctx, tx, orgID, inc.ID, &actorUserID, "user", "template_applied",
			fmt.Sprintf("Created from template %q (%d checklist items, %d runbooks)", tpl.Name, len(tpl.Checklist), len(tpl.RunbookLinks)),
			requestID,
			map[string]any{
				"template_id":   tpl.ID.String(),
				"checklist":     tpl.Checklist,
				"runbook_links": tpl.RunbookLinks,
			},
		); err != nil {
			return err
		}
		if w.audit != nil {
			if _, err := w.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "incident.created_from_template",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata:       map[string]any{"template_id": tpl.ID.String()},
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if txErr != nil {
		return Incident{}, txErr
	}
	return inc, nil
}
