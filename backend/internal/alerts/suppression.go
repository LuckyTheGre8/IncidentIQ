package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const maxMaintenanceWindowDuration = 14 * 24 * time.Hour

// ErrInvalidSuppression indicates an invalid maintenance window or inhibition rule definition.
var ErrInvalidSuppression = errors.New("invalid suppression configuration")

// MaintenanceWindow represents a time-bounded scoped alert suppression rule.
type MaintenanceWindow struct {
	ID                    uuid.UUID         `json:"id"`
	OrganizationID        uuid.UUID         `json:"organization_id"`
	Name                  string            `json:"name"`
	Reason                string            `json:"reason,omitempty"`
	ServiceID             *uuid.UUID        `json:"service_id,omitempty"`
	Environment           string            `json:"environment,omitempty"`
	MatchLabels           map[string]string `json:"match_labels"`
	StartsAt              time.Time         `json:"starts_at"`
	EndsAt                time.Time         `json:"ends_at"`
	AllowCriticalOverride bool              `json:"allow_critical_override"`
	AllowSecurityOverride bool              `json:"allow_security_override"`
	Enabled               bool              `json:"enabled"`
	CreatedByUserID       *uuid.UUID        `json:"created_by_user_id,omitempty"`
	CreatedAt             time.Time         `json:"created_at"`
}

// CreateMaintenanceWindowParams defines validated inputs for creating a maintenance window.
type CreateMaintenanceWindowParams struct {
	Name                  string
	Reason                string
	ServiceID             *uuid.UUID
	Environment           string
	MatchLabels           map[string]string
	StartsAt              time.Time
	EndsAt                time.Time
	AllowCriticalOverride bool
	AllowSecurityOverride bool
}

// AlertSuppression records an auditable decision to suppress an alert event.
type AlertSuppression struct {
	ID              uuid.UUID `json:"id"`
	OrganizationID  uuid.UUID `json:"organization_id"`
	AlertEventID    uuid.UUID `json:"alert_event_id"`
	SuppressionType string    `json:"suppression_type"`
	RuleID          uuid.UUID `json:"rule_id"`
	RuleName        string    `json:"rule_name"`
	Reason          string    `json:"reason"`
	SuppressedAt    time.Time `json:"suppressed_at"`
}

// SuppressionService evaluates time-bounded maintenance windows and inhibition rules safely.
type SuppressionService struct {
	pool  *pgxpool.Pool
	audit *audit.Repository
}

// NewSuppressionService constructs a tenant-scoped SuppressionService.
func NewSuppressionService(pool *pgxpool.Pool, auditRepo *audit.Repository) *SuppressionService {
	return &SuppressionService{pool: pool, audit: auditRepo}
}

// IsCriticalSignal reports whether ev has critical severity.
func IsCriticalSignal(ev AlertEvent) bool {
	sev := strings.ToLower(strings.TrimSpace(ev.Severity))
	return sev == "critical" || sev == "crit" || sev == "p1"
}

// IsSecurityOrSafetySignal reports whether an alert carries explicit security/safety indicators.
func IsSecurityOrSafetySignal(ev AlertEvent) bool {
	cat := strings.ToLower(strings.TrimSpace(ev.Labels["category"]))
	safety := strings.ToLower(strings.TrimSpace(ev.Labels["safety"]))
	if cat == "security" || cat == "safety" || safety == "true" {
		return true
	}
	lowerTitle := strings.ToLower(ev.Title + " " + ev.Labels["alertname"])
	return strings.Contains(lowerTitle, "security") || strings.Contains(lowerTitle, "breach") || strings.Contains(lowerTitle, "intrusion")
}

// MatchesLabels reports whether target contains all key/value pairs in matcher.
func MatchesLabels(matcher, target map[string]string) bool {
	for k, expected := range matcher {
		if target == nil {
			return false
		}
		if strings.TrimSpace(target[k]) != strings.TrimSpace(expected) {
			return false
		}
	}
	return true
}

func extractEventEnvironment(labels map[string]string) string {
	for _, k := range []string{"deployment_environment_name", "deployment_environment", "environment", "env"} {
		if v := strings.TrimSpace(labels[k]); v != "" {
			return v
		}
	}
	return ""
}

// CreateMaintenanceWindow validates bounds and persists a scoped maintenance window.
func (s *SuppressionService) CreateMaintenanceWindow(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateMaintenanceWindowParams,
) (MaintenanceWindow, error) {
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return MaintenanceWindow{}, fmt.Errorf("%w: name is required", ErrInvalidSuppression)
	}
	if !params.EndsAt.After(params.StartsAt) {
		return MaintenanceWindow{}, fmt.Errorf("%w: ends_at must be after starts_at", ErrInvalidSuppression)
	}
	if params.EndsAt.Sub(params.StartsAt) > maxMaintenanceWindowDuration {
		return MaintenanceWindow{}, fmt.Errorf("%w: maintenance window cannot exceed 14 days", ErrInvalidSuppression)
	}

	labels := map[string]string{}
	for k, v := range params.MatchLabels {
		cleanK := strings.TrimSpace(k)
		if cleanK != "" {
			labels[cleanK] = strings.TrimSpace(v)
		}
	}
	labelsJSON, _ := json.Marshal(labels)

	var w MaintenanceWindow
	var rawLabels []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO maintenance_windows (
			organization_id, name, reason, service_id, environment, match_labels,
			starts_at, ends_at, allow_critical_override, allow_security_override, created_by_user_id
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id, organization_id, name, reason, service_id, environment, match_labels,
			starts_at, ends_at, allow_critical_override, allow_security_override, enabled, created_by_user_id, created_at
	`, orgID, name, strings.TrimSpace(params.Reason), params.ServiceID, strings.ToLower(strings.TrimSpace(params.Environment)),
		labelsJSON, params.StartsAt.UTC(), params.EndsAt.UTC(), params.AllowCriticalOverride, params.AllowSecurityOverride, actorUserID,
	).Scan(
		&w.ID, &w.OrganizationID, &w.Name, &w.Reason, &w.ServiceID, &w.Environment, &rawLabels,
		&w.StartsAt, &w.EndsAt, &w.AllowCriticalOverride, &w.AllowSecurityOverride, &w.Enabled, &w.CreatedByUserID, &w.CreatedAt,
	)
	if err != nil {
		return MaintenanceWindow{}, database.MapPgError("create maintenance window", err)
	}
	w.MatchLabels = map[string]string{}
	_ = json.Unmarshal(rawLabels, &w.MatchLabels)
	return w, nil
}

// ListMaintenanceWindows returns all maintenance windows for an organization.
func (s *SuppressionService) ListMaintenanceWindows(ctx context.Context, orgID uuid.UUID) ([]MaintenanceWindow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, organization_id, name, reason, service_id, environment, match_labels,
			starts_at, ends_at, allow_critical_override, allow_security_override, enabled, created_by_user_id, created_at
		FROM maintenance_windows
		WHERE organization_id = $1
		ORDER BY starts_at DESC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list maintenance windows: %w", err)
	}
	defer rows.Close()

	out := make([]MaintenanceWindow, 0)
	for rows.Next() {
		var w MaintenanceWindow
		var rawLabels []byte
		if err := rows.Scan(
			&w.ID, &w.OrganizationID, &w.Name, &w.Reason, &w.ServiceID, &w.Environment, &rawLabels,
			&w.StartsAt, &w.EndsAt, &w.AllowCriticalOverride, &w.AllowSecurityOverride, &w.Enabled, &w.CreatedByUserID, &w.CreatedAt,
		); err != nil {
			return nil, err
		}
		w.MatchLabels = map[string]string{}
		_ = json.Unmarshal(rawLabels, &w.MatchLabels)
		out = append(out, w)
	}
	return out, rows.Err()
}

// EvaluateSuppression checks active maintenance windows (and inhibition rules when added)
// for a firing AlertEvent and persists an auditable suppression record if matched.
func (s *SuppressionService) EvaluateSuppression(ctx context.Context, ev AlertEvent) (bool, *AlertSuppression, error) {
	if s == nil || s.pool == nil {
		return false, nil, nil
	}
	// Resolved signals always flow through so open incidents can close/update properly.
	if strings.ToLower(strings.TrimSpace(ev.Status)) == "resolved" {
		return false, nil, nil
	}

	at := ev.SourceTimestamp
	if at.IsZero() {
		at = time.Now().UTC()
	}

	windows, err := s.ListMaintenanceWindows(ctx, ev.OrganizationID)
	if err != nil {
		return false, nil, err
	}
	for _, w := range windows {
		if !w.Enabled || at.Before(w.StartsAt) || at.After(w.EndsAt) {
			continue
		}
		if w.ServiceID != nil && (ev.ServiceID == nil || *ev.ServiceID != *w.ServiceID) {
			continue
		}
		if w.Environment != "" {
			evEnv := extractEventEnvironment(ev.Labels)
			if !strings.EqualFold(w.Environment, evEnv) {
				continue
			}
		}
		if !MatchesLabels(w.MatchLabels, ev.Labels) {
			continue
		}
		if IsCriticalSignal(ev) && !w.AllowCriticalOverride {
			continue
		}
		if IsSecurityOrSafetySignal(ev) && !w.AllowSecurityOverride {
			continue
		}

		sup, recErr := s.recordSuppression(ctx, ev.OrganizationID, ev.ID, "maintenance_window", w.ID, w.Name, w.Reason)
		if recErr != nil {
			return false, nil, recErr
		}
		return true, &sup, nil
	}

	return s.evaluateInhibitionForEvent(ctx, ev)
}

func (s *SuppressionService) recordSuppression(
	ctx context.Context,
	orgID, alertEventID uuid.UUID,
	supType string,
	ruleID uuid.UUID,
	ruleName, reason string,
) (AlertSuppression, error) {
	var sup AlertSuppression
	txErr := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			INSERT INTO alert_suppressions (
				organization_id, alert_event_id, suppression_type, rule_id, rule_name, reason
			)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (organization_id, alert_event_id) DO UPDATE
			SET reason = EXCLUDED.reason
			RETURNING id, organization_id, alert_event_id, suppression_type, rule_id, rule_name, reason, suppressed_at
		`, orgID, alertEventID, supType, ruleID, ruleName, reason)
		if err := row.Scan(
			&sup.ID, &sup.OrganizationID, &sup.AlertEventID, &sup.SuppressionType,
			&sup.RuleID, &sup.RuleName, &sup.Reason, &sup.SuppressedAt,
		); err != nil {
			return err
		}
		if s.audit != nil {
			_, _ = s.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorType:      "system",
				Action:         "alert.suppressed",
				ResourceType:   "alert_event",
				ResourceID:     alertEventID.String(),
				Outcome:        "success",
				Metadata: map[string]any{
					"suppression_type": supType,
					"rule_id":          ruleID.String(),
					"rule_name":        ruleName,
				},
			})
		}
		return nil
	})
	return sup, txErr
}
