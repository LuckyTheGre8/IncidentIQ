package incidents

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// GroupingStrategy identifies how incoming alert signals map to incident groups.
type GroupingStrategy string

const (
	GroupByFingerprint      GroupingStrategy = "fingerprint"
	GroupByServiceAlertName GroupingStrategy = "service_alertname"
	GroupByService          GroupingStrategy = "service"
)

// GroupingConfig controls explicit, documented alert-to-incident correlation rules.
type GroupingConfig struct {
	Strategy            GroupingStrategy
	DeduplicationWindow time.Duration
	ReopenWindow        time.Duration
}

// DefaultGroupingConfig returns safe default grouping and reopen windows.
func DefaultGroupingConfig() GroupingConfig {
	return GroupingConfig{
		Strategy:            GroupByFingerprint,
		DeduplicationWindow: 30 * time.Minute,
		ReopenWindow:        15 * time.Minute,
	}
}

// AlertSignal carries normalized alert event attributes for incident grouping without
// coupling the incidents domain directly to the webhook intake package.
type AlertSignal struct {
	AlertEventID    uuid.UUID
	OrganizationID  uuid.UUID
	ServiceID       *uuid.UUID
	Fingerprint     string
	Status          string
	Severity        string
	Title           string
	Labels          map[string]string
	Annotations     map[string]string
	SourceTimestamp time.Time
}

// AssociationResult reports the outcome of associating an alert signal with an incident.
type AssociationResult struct {
	Outcome    string
	GroupKey   string
	GroupRule  string
	IncidentID uuid.UUID
	Reopened   bool
}

// GroupingService maps alert signals to incidents transactionally according to GroupingConfig.
type GroupingService struct {
	pool   *pgxpool.Pool
	repo   *Repository
	audit  *audit.Repository
	cfg    GroupingConfig
	logger *slog.Logger
}

// NewGroupingService creates an alert-to-incident grouping service.
func NewGroupingService(
	pool *pgxpool.Pool,
	repo *Repository,
	auditRepo *audit.Repository,
	cfg GroupingConfig,
	logger *slog.Logger,
) *GroupingService {
	if cfg.Strategy == "" {
		cfg.Strategy = GroupByFingerprint
	}
	if cfg.DeduplicationWindow <= 0 {
		cfg.DeduplicationWindow = 30 * time.Minute
	}
	if cfg.ReopenWindow < 0 {
		cfg.ReopenWindow = 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &GroupingService{
		pool:   pool,
		repo:   repo,
		audit:  auditRepo,
		cfg:    cfg,
		logger: logger,
	}
}

// DeriveGroupKey computes the deterministic group_key and grouping_rule for signal.
func DeriveGroupKey(cfg GroupingConfig, signal AlertSignal) (groupKey, rule string) {
	serviceKey := ""
	if signal.ServiceID != nil {
		serviceKey = signal.ServiceID.String()
	} else if s := strings.ToLower(strings.TrimSpace(signal.Labels["service_name"])); s != "" {
		serviceKey = s
	} else if s := strings.ToLower(strings.TrimSpace(signal.Labels["service"])); s != "" {
		serviceKey = s
	}

	alertName := strings.ToLower(strings.TrimSpace(signal.Labels["alertname"]))

	switch cfg.Strategy {
	case GroupByServiceAlertName:
		if serviceKey != "" && alertName != "" {
			return "svc_alert:" + serviceKey + ":" + alertName, string(GroupByServiceAlertName)
		}
	case GroupByService:
		if serviceKey != "" {
			return "svc:" + serviceKey, string(GroupByService)
		}
	}
	return "fp:" + strings.TrimSpace(signal.Fingerprint), string(GroupByFingerprint)
}

// AssociateAlertSignal atomically associates signal with a new or existing incident.
func (s *GroupingService) AssociateAlertSignal(ctx context.Context, signal AlertSignal) (AssociationResult, error) {
	if s == nil || s.pool == nil || s.repo == nil {
		return AssociationResult{}, errors.New("grouping service dependencies unavailable")
	}
	if signal.AlertEventID == uuid.Nil || signal.OrganizationID == uuid.Nil {
		return AssociationResult{}, errors.New("alert_event_id and organization_id are required")
	}
	if strings.TrimSpace(signal.Fingerprint) == "" {
		return AssociationResult{}, errors.New("alert fingerprint is required for grouping")
	}

	groupKey, groupRule := DeriveGroupKey(s.cfg, signal)
	signalTS := signal.SourceTimestamp.UTC()
	if signalTS.IsZero() {
		signalTS = time.Now().UTC()
	}
	normalizedSev := NormalizeSeverity(signal.Severity)

	var out AssociationResult
	out.GroupKey = groupKey
	out.GroupRule = groupRule

	err := database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialize concurrent grouping decisions for the same (organization_id, group_key).
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, signal.OrganizationID.String()+":"+groupKey); err != nil {
			return fmt.Errorf("acquire grouping lock: %w", err)
		}

		group, err := getGroupForUpdateTx(ctx, tx, signal.OrganizationID, groupKey)
		if err != nil && !errors.Is(err, database.ErrNotFound) {
			return err
		}

		if errors.Is(err, database.ErrNotFound) {
			if signal.Status != "firing" {
				out.Outcome = "ignored_orphan_resolved"
				return nil
			}
			inc, openErr := s.openNewIncidentForSignalTx(ctx, tx, signal, normalizedSev, groupKey, groupRule, signalTS)
			if openErr != nil {
				return openErr
			}
			out.Outcome = "created_incident"
			out.IncidentID = inc.ID
			return nil
		}

		inc, err := s.repo.GetIncidentForUpdateTx(ctx, tx, signal.OrganizationID, group.IncidentID)
		if err != nil {
			return err
		}

		switch inc.Status {
		case StatusOpen, StatusAcknowledged, StatusInvestigating:
			if signal.Status == "firing" && signalTS.After(group.WindowExpiresAt) {
				// Active incident stays linked only if still non-terminal? No: active open/ack/investigating
				// incident captures related signals until resolved; extend group window and attach alert.
				_ = inc.Status
			}
			return s.attachToActiveIncidentTx(ctx, tx, group, inc, signal, normalizedSev, signalTS, &out)

		case StatusResolved:
			return s.handleSignalForResolvedIncidentTx(ctx, tx, group, inc, signal, normalizedSev, groupKey, groupRule, signalTS, &out)

		case StatusClosed:
			// Closed incidents are terminal and must never be reopened by alerts.
			if signal.Status != "firing" {
				out.Outcome = "ignored_closed_resolved"
				out.IncidentID = inc.ID
				return nil
			}
			newInc, openErr := s.replaceGroupWithNewIncidentTx(ctx, tx, group, signal, normalizedSev, groupKey, groupRule, signalTS)
			if openErr != nil {
				return openErr
			}
			out.Outcome = "created_new_after_closed"
			out.IncidentID = newInc.ID
			return nil

		default:
			return fmt.Errorf("unexpected incident status %q", inc.Status)
		}
	})
	if err != nil {
		return AssociationResult{}, err
	}
	return out, nil
}

func (s *GroupingService) openNewIncidentForSignalTx(
	ctx context.Context,
	tx pgx.Tx,
	signal AlertSignal,
	severity, groupKey, groupRule string,
	signalTS time.Time,
) (Incident, error) {
	title := strings.TrimSpace(signal.Title)
	if title == "" {
		title = "Alert " + signal.Fingerprint
	}
	desc := security.RedactText(strings.TrimSpace(signal.Annotations["description"]))
	inc, err := s.repo.CreateIncidentTx(ctx, tx, signal.OrganizationID, CreateIncidentParams{
		ServiceID:   signal.ServiceID,
		Title:       title,
		Description: desc,
		Severity:    severity,
		OpenedAt:    signalTS,
	})
	if err != nil {
		return Incident{}, err
	}

	if err := s.repo.LinkAlertTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID); err != nil {
		return Incident{}, err
	}

	windowEnd := signalTS.Add(s.cfg.DeduplicationWindow)
	if _, err := tx.Exec(ctx, `
		INSERT INTO incident_groups (id, organization_id, group_key, grouping_rule, incident_id, service_id, window_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, uuid.New(), signal.OrganizationID, groupKey, groupRule, inc.ID, signal.ServiceID, windowEnd); err != nil {
		return Incident{}, database.MapPgError("create incident group", err)
	}

	meta := map[string]any{
		"alert_event_id": signal.AlertEventID.String(),
		"fingerprint":    signal.Fingerprint,
		"group_key":      groupKey,
		"grouping_rule":  groupRule,
		"severity":       inc.Severity,
	}
	if _, err := s.repo.AppendTimelineEventTx(ctx, tx, signal.OrganizationID, inc.ID, nil, "system", "incident.opened_from_alert",
		fmt.Sprintf("Incident #%d opened from firing alert (%s)", inc.IncidentNumber, inc.Title), "", meta); err != nil {
		return Incident{}, err
	}

	if s.audit != nil {
		if _, err := s.audit.AppendTx(ctx, tx, audit.AppendParams{
			OrganizationID: signal.OrganizationID,
			ActorType:      "system",
			Action:         "incident.opened",
			ResourceType:   "incident",
			ResourceID:     inc.ID.String(),
			Outcome:        "success",
			Metadata:       meta,
		}); err != nil {
			return Incident{}, err
		}
	}
	return inc, nil
}

func (s *GroupingService) replaceGroupWithNewIncidentTx(
	ctx context.Context,
	tx pgx.Tx,
	group IncidentGroup,
	signal AlertSignal,
	severity, groupKey, groupRule string,
	signalTS time.Time,
) (Incident, error) {
	title := strings.TrimSpace(signal.Title)
	if title == "" {
		title = "Alert " + signal.Fingerprint
	}
	desc := security.RedactText(strings.TrimSpace(signal.Annotations["description"]))
	inc, err := s.repo.CreateIncidentTx(ctx, tx, signal.OrganizationID, CreateIncidentParams{
		ServiceID:   signal.ServiceID,
		Title:       title,
		Description: desc,
		Severity:    severity,
		OpenedAt:    signalTS,
	})
	if err != nil {
		return Incident{}, err
	}
	if err := s.repo.LinkAlertTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID); err != nil {
		return Incident{}, err
	}
	windowEnd := signalTS.Add(s.cfg.DeduplicationWindow)
	if _, err := tx.Exec(ctx, `
		UPDATE incident_groups
		SET incident_id = $1,
		    service_id = COALESCE($2, service_id),
		    grouping_rule = $3,
		    window_expires_at = $4,
		    updated_at = NOW()
		WHERE organization_id = $5 AND id = $6
	`, inc.ID, signal.ServiceID, groupRule, windowEnd, signal.OrganizationID, group.ID); err != nil {
		return Incident{}, fmt.Errorf("update incident group target: %w", err)
	}

	meta := map[string]any{
		"alert_event_id":       signal.AlertEventID.String(),
		"fingerprint":          signal.Fingerprint,
		"previous_incident_id": group.IncidentID.String(),
		"group_key":            groupKey,
		"grouping_rule":        groupRule,
	}
	if _, err := s.repo.AppendTimelineEventTx(ctx, tx, signal.OrganizationID, inc.ID, nil, "system", "incident.opened_from_alert",
		fmt.Sprintf("New incident #%d opened from alert (%s)", inc.IncidentNumber, inc.Title), "", meta); err != nil {
		return Incident{}, err
	}
	if s.audit != nil {
		if _, err := s.audit.AppendTx(ctx, tx, audit.AppendParams{
			OrganizationID: signal.OrganizationID,
			ActorType:      "system",
			Action:         "incident.opened",
			ResourceType:   "incident",
			ResourceID:     inc.ID.String(),
			Outcome:        "success",
			Metadata:       meta,
		}); err != nil {
			return Incident{}, err
		}
	}
	return inc, nil
}

func (s *GroupingService) attachToActiveIncidentTx(
	ctx context.Context,
	tx pgx.Tx,
	group IncidentGroup,
	inc Incident,
	signal AlertSignal,
	signalSev string,
	signalTS time.Time,
	out *AssociationResult,
) error {
	newlyLinked, err := s.repo.LinkAlertIdempotentTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID)
	if err != nil {
		return err
	}

	newSeverity := inc.Severity
	escalated := false
	if signal.Status == "firing" && SeverityRank(signalSev) > SeverityRank(inc.Severity) {
		newSeverity = signalSev
		escalated = true
	}

	serviceUpdate := inc.ServiceID
	if serviceUpdate == nil && signal.ServiceID != nil {
		serviceUpdate = signal.ServiceID
	}
	if _, err := tx.Exec(ctx, `
		UPDATE incidents
		SET severity = $1,
		    service_id = $2,
		    updated_at = NOW()
		WHERE organization_id = $3 AND id = $4
	`, newSeverity, serviceUpdate, signal.OrganizationID, inc.ID); err != nil {
		return fmt.Errorf("update active incident on alert: %w", err)
	}

	newWindowEnd := signalTS.Add(s.cfg.DeduplicationWindow)
	if newWindowEnd.After(group.WindowExpiresAt) {
		if _, err := tx.Exec(ctx, `
			UPDATE incident_groups
			SET window_expires_at = $1,
			    updated_at = NOW()
			WHERE organization_id = $2 AND id = $3
		`, newWindowEnd, signal.OrganizationID, group.ID); err != nil {
			return fmt.Errorf("extend group window: %w", err)
		}
	}

	if newlyLinked {
		eventType := "alert.linked"
		summary := fmt.Sprintf("Linked firing alert (%s)", signal.Title)
		if signal.Status == "resolved" {
			eventType = "alert.resolved_signal"
			summary = fmt.Sprintf("Alert signal resolved (%s); incident remains %s for investigation", signal.Title, inc.Status)
		}
		meta := map[string]any{
			"alert_event_id": signal.AlertEventID.String(),
			"alert_status":   signal.Status,
			"fingerprint":    signal.Fingerprint,
			"severity":       signalSev,
		}
		if escalated {
			meta["previous_severity"] = inc.Severity
			meta["new_severity"] = newSeverity
		}
		if _, err := s.repo.AppendTimelineEventTx(ctx, tx, signal.OrganizationID, inc.ID, nil, "system", eventType, summary, "", meta); err != nil {
			return err
		}
	}

	out.Outcome = "linked_active_incident"
	out.IncidentID = inc.ID
	return nil
}

func (s *GroupingService) handleSignalForResolvedIncidentTx(
	ctx context.Context,
	tx pgx.Tx,
	group IncidentGroup,
	inc Incident,
	signal AlertSignal,
	signalSev, groupKey, groupRule string,
	signalTS time.Time,
	out *AssociationResult,
) error {
	if signal.Status != "firing" {
		if err := s.repo.LinkAlertTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID); err != nil {
			return err
		}
		out.Outcome = "linked_resolved_incident"
		out.IncidentID = inc.ID
		return nil
	}

	// Only reopen a resolved incident if the firing alert happened after resolution and within ReopenWindow.
	withinReopen := s.cfg.ReopenWindow > 0 && inc.ResolvedAt != nil &&
		!signalTS.Before(inc.ResolvedAt.UTC()) &&
		signalTS.Sub(inc.ResolvedAt.UTC()) <= s.cfg.ReopenWindow

	if withinReopen {
		newSeverity := inc.Severity
		if SeverityRank(signalSev) > SeverityRank(inc.Severity) {
			newSeverity = signalSev
		}
		if _, err := tx.Exec(ctx, `
			UPDATE incidents
			SET status = 'open',
			    resolved_at = NULL,
			    severity = $1,
			    updated_at = NOW()
			WHERE organization_id = $2 AND id = $3
		`, newSeverity, signal.OrganizationID, inc.ID); err != nil {
			return fmt.Errorf("reopen incident from alert: %w", err)
		}
		if err := s.repo.LinkAlertTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID); err != nil {
			return err
		}
		windowEnd := signalTS.Add(s.cfg.DeduplicationWindow)
		if _, err := tx.Exec(ctx, `
			UPDATE incident_groups SET window_expires_at = $1, updated_at = NOW()
			WHERE organization_id = $2 AND id = $3
		`, windowEnd, signal.OrganizationID, group.ID); err != nil {
			return fmt.Errorf("refresh incident group window: %w", err)
		}

		meta := map[string]any{
			"alert_event_id":  signal.AlertEventID.String(),
			"fingerprint":     signal.Fingerprint,
			"previous_status": StatusResolved,
			"new_status":      StatusOpen,
			"reopen_window":   s.cfg.ReopenWindow.String(),
		}
		if _, err := s.repo.AppendTimelineEventTx(ctx, tx, signal.OrganizationID, inc.ID, nil, "system", "incident.reopened_by_alert",
			fmt.Sprintf("Incident reopened after matching alert fired within %s reopen window", s.cfg.ReopenWindow), "", meta); err != nil {
			return err
		}
		if s.audit != nil {
			if _, err := s.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: signal.OrganizationID,
				ActorType:      "system",
				Action:         "incident.reopened",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				Metadata:       meta,
			}); err != nil {
				return err
			}
		}

		out.Outcome = "reopened_incident"
		out.IncidentID = inc.ID
		out.Reopened = true
		return nil
	}

	// Late historical firing alert older than resolved_at attaches as evidence without reopening.
	if inc.ResolvedAt != nil && signalTS.Before(inc.ResolvedAt.UTC()) {
		if err := s.repo.LinkAlertTx(ctx, tx, signal.OrganizationID, inc.ID, signal.AlertEventID); err != nil {
			return err
		}
		out.Outcome = "linked_late_signal_without_reopen"
		out.IncidentID = inc.ID
		return nil
	}

	// Fresh firing alert outside ReopenWindow opens a new incident.
	newInc, err := s.replaceGroupWithNewIncidentTx(ctx, tx, group, signal, signalSev, groupKey, groupRule, signalTS)
	if err != nil {
		return err
	}
	out.Outcome = "created_new_after_reopen_window"
	out.IncidentID = newInc.ID
	return nil
}

func getGroupForUpdateTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID, groupKey string) (IncidentGroup, error) {
	var g IncidentGroup
	err := tx.QueryRow(ctx, `
		SELECT id, organization_id, group_key, grouping_rule, incident_id, service_id, window_expires_at, created_at, updated_at
		FROM incident_groups
		WHERE organization_id = $1 AND group_key = $2
		FOR UPDATE
	`, orgID, groupKey).Scan(
		&g.ID, &g.OrganizationID, &g.GroupKey, &g.GroupingRule,
		&g.IncidentID, &g.ServiceID, &g.WindowExpiresAt, &g.CreatedAt, &g.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return IncidentGroup{}, database.ErrNotFound
		}
		return IncidentGroup{}, fmt.Errorf("lock incident group: %w", err)
	}
	return g, nil
}
