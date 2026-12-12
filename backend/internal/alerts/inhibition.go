package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
)

// InhibitionRule suppresses target alerts whenever a matching source alert is actively firing.
type InhibitionRule struct {
	ID                    uuid.UUID         `json:"id"`
	OrganizationID        uuid.UUID         `json:"organization_id"`
	Name                  string            `json:"name"`
	SourceMatchLabels     map[string]string `json:"source_match_labels"`
	TargetMatchLabels     map[string]string `json:"target_match_labels"`
	EqualLabels           []string          `json:"equal_labels"`
	AllowCriticalOverride bool              `json:"allow_critical_override"`
	Enabled               bool              `json:"enabled"`
	CreatedByUserID       *uuid.UUID        `json:"created_by_user_id,omitempty"`
	CreatedAt             time.Time         `json:"created_at"`
}

// CreateInhibitionRuleParams defines validated inputs for creating an alert inhibition rule.
type CreateInhibitionRuleParams struct {
	Name                  string
	SourceMatchLabels     map[string]string
	TargetMatchLabels     map[string]string
	EqualLabels           []string
	AllowCriticalOverride bool
}

// NoiseAnalytics summarizes suppression counts and noisy alert fingerprints.
type NoiseAnalytics struct {
	OrganizationID          uuid.UUID          `json:"organization_id"`
	TotalAlerts             int                `json:"total_alerts"`
	SuppressedTotal         int                `json:"suppressed_total"`
	SuppressedByMaintenance int                `json:"suppressed_by_maintenance"`
	SuppressedByInhibition  int                `json:"suppressed_by_inhibition"`
	SuppressionRatePercent  float64            `json:"suppression_rate_percent"`
	TopFingerprints         []FingerprintCount `json:"top_fingerprints"`
}

// FingerprintCount ranks frequently firing alert fingerprints.
type FingerprintCount struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Count       int    `json:"count"`
}

// CreateInhibitionRule validates and persists a tenant-scoped inhibition rule.
func (s *SuppressionService) CreateInhibitionRule(
	ctx context.Context,
	orgID, actorUserID uuid.UUID,
	params CreateInhibitionRuleParams,
) (InhibitionRule, error) {
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return InhibitionRule{}, fmt.Errorf("%w: inhibition rule name is required", ErrInvalidSuppression)
	}
	if len(params.SourceMatchLabels) == 0 || len(params.TargetMatchLabels) == 0 {
		return InhibitionRule{}, fmt.Errorf("%w: both source_match_labels and target_match_labels are required", ErrInvalidSuppression)
	}

	srcJSON, _ := json.Marshal(params.SourceMatchLabels)
	tgtJSON, _ := json.Marshal(params.TargetMatchLabels)
	eqLabels := params.EqualLabels
	if eqLabels == nil {
		eqLabels = []string{}
	}
	eqJSON, _ := json.Marshal(eqLabels)

	var r InhibitionRule
	var srcRaw, tgtRaw, eqRaw []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO alert_inhibition_rules (
			organization_id, name, source_match_labels, target_match_labels, equal_labels,
			allow_critical_override, created_by_user_id
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING id, organization_id, name, source_match_labels, target_match_labels,
			equal_labels, allow_critical_override, enabled, created_by_user_id, created_at
	`, orgID, name, srcJSON, tgtJSON, eqJSON, params.AllowCriticalOverride, actorUserID).Scan(
		&r.ID, &r.OrganizationID, &r.Name, &srcRaw, &tgtRaw, &eqRaw,
		&r.AllowCriticalOverride, &r.Enabled, &r.CreatedByUserID, &r.CreatedAt,
	)
	if err != nil {
		return InhibitionRule{}, database.MapPgError("create inhibition rule", err)
	}
	r.SourceMatchLabels = map[string]string{}
	r.TargetMatchLabels = map[string]string{}
	r.EqualLabels = []string{}
	_ = json.Unmarshal(srcRaw, &r.SourceMatchLabels)
	_ = json.Unmarshal(tgtRaw, &r.TargetMatchLabels)
	_ = json.Unmarshal(eqRaw, &r.EqualLabels)
	return r, nil
}

// ListInhibitionRules returns all inhibition rules for an organization.
func (s *SuppressionService) ListInhibitionRules(ctx context.Context, orgID uuid.UUID) ([]InhibitionRule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, organization_id, name, source_match_labels, target_match_labels,
			equal_labels, allow_critical_override, enabled, created_by_user_id, created_at
		FROM alert_inhibition_rules
		WHERE organization_id = $1
		ORDER BY created_at DESC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list inhibition rules: %w", err)
	}
	defer rows.Close()

	out := make([]InhibitionRule, 0)
	for rows.Next() {
		var r InhibitionRule
		var srcRaw, tgtRaw, eqRaw []byte
		if err := rows.Scan(
			&r.ID, &r.OrganizationID, &r.Name, &srcRaw, &tgtRaw, &eqRaw,
			&r.AllowCriticalOverride, &r.Enabled, &r.CreatedByUserID, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		r.SourceMatchLabels = map[string]string{}
		r.TargetMatchLabels = map[string]string{}
		r.EqualLabels = []string{}
		_ = json.Unmarshal(srcRaw, &r.SourceMatchLabels)
		_ = json.Unmarshal(tgtRaw, &r.TargetMatchLabels)
		_ = json.Unmarshal(eqRaw, &r.EqualLabels)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SuppressionService) evaluateInhibitionForEvent(ctx context.Context, ev AlertEvent) (bool, *AlertSuppression, error) {
	rules, err := s.ListInhibitionRules(ctx, ev.OrganizationID)
	if err != nil || len(rules) == 0 {
		return false, nil, err
	}

	recentRows, err := s.pool.Query(ctx, `
		SELECT id, labels
		FROM alert_events
		WHERE organization_id = $1
		  AND status = 'firing'
		  AND id <> $2
		  AND source_timestamp >= NOW() - INTERVAL '24 hours'
		ORDER BY source_timestamp DESC
		LIMIT 100
	`, ev.OrganizationID, ev.ID)
	if err != nil {
		return false, nil, fmt.Errorf("query firing source alerts for inhibition: %w", err)
	}
	defer recentRows.Close()

	type candidateSource struct {
		ID     uuid.UUID
		Labels map[string]string
	}
	sources := make([]candidateSource, 0)
	for recentRows.Next() {
		var c candidateSource
		var raw []byte
		if err := recentRows.Scan(&c.ID, &raw); err != nil {
			return false, nil, err
		}
		c.Labels = map[string]string{}
		_ = json.Unmarshal(raw, &c.Labels)
		sources = append(sources, c)
	}
	if err := recentRows.Err(); err != nil {
		return false, nil, err
	}

	for _, rule := range rules {
		if !rule.Enabled || !MatchesLabels(rule.TargetMatchLabels, ev.Labels) {
			continue
		}
		if IsCriticalSignal(ev) && !rule.AllowCriticalOverride {
			continue
		}
		if IsSecurityOrSafetySignal(ev) {
			continue
		}
		for _, src := range sources {
			if !MatchesLabels(rule.SourceMatchLabels, src.Labels) {
				continue
			}
			equalOK := true
			for _, eqKey := range rule.EqualLabels {
				if strings.TrimSpace(src.Labels[eqKey]) == "" || src.Labels[eqKey] != ev.Labels[eqKey] {
					equalOK = false
					break
				}
			}
			if !equalOK {
				continue
			}
			sup, recErr := s.recordSuppression(
				ctx, ev.OrganizationID, ev.ID, "inhibition", rule.ID, rule.Name,
				fmt.Sprintf("inhibited by active firing alert %s", src.ID),
			)
			if recErr != nil {
				return false, nil, recErr
			}
			return true, &sup, nil
		}
	}
	return false, nil, nil
}

// ComputeNoiseAnalytics reports suppression counts and frequent fingerprints for an organization.
func (s *SuppressionService) ComputeNoiseAnalytics(ctx context.Context, orgID uuid.UUID) (NoiseAnalytics, error) {
	out := NoiseAnalytics{
		OrganizationID:  orgID,
		TopFingerprints: []FingerprintCount{},
	}

	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM alert_events WHERE organization_id = $1`, orgID).Scan(&out.TotalAlerts); err != nil {
		return NoiseAnalytics{}, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT suppression_type, COUNT(*)
		FROM alert_suppressions
		WHERE organization_id = $1
		GROUP BY suppression_type
	`, orgID)
	if err != nil {
		return NoiseAnalytics{}, err
	}
	for rows.Next() {
		var stype string
		var cnt int
		if err := rows.Scan(&stype, &cnt); err != nil {
			rows.Close()
			return NoiseAnalytics{}, err
		}
		out.SuppressedTotal += cnt
		switch stype {
		case "maintenance_window":
			out.SuppressedByMaintenance = cnt
		case "inhibition":
			out.SuppressedByInhibition = cnt
		}
	}
	rows.Close()

	if out.TotalAlerts > 0 {
		out.SuppressionRatePercent = float64(out.SuppressedTotal*10000/out.TotalAlerts) / 100.0
	}

	fpRows, err := s.pool.Query(ctx, `
		SELECT fingerprint, MAX(title), COUNT(*) AS c
		FROM alert_events
		WHERE organization_id = $1
		GROUP BY fingerprint
		ORDER BY c DESC
		LIMIT 10
	`, orgID)
	if err != nil {
		return NoiseAnalytics{}, err
	}
	defer fpRows.Close()
	for fpRows.Next() {
		var fc FingerprintCount
		if err := fpRows.Scan(&fc.Fingerprint, &fc.Title, &fc.Count); err != nil {
			return NoiseAnalytics{}, err
		}
		out.TopFingerprints = append(out.TopFingerprints, fc)
	}
	return out, fpRows.Err()
}
