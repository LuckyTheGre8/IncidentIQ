package slo

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	DataStatusOK               = "ok"
	DataStatusPartial          = "partial"
	DataStatusInsufficientData = "insufficient_data"
)

// TimeInterval represents one incident outage interval with its severity.
type TimeInterval struct {
	Start    time.Time
	End      time.Time
	Severity string
}

// MetricSamples captures aggregated request-level SLI counts from an external TSDB.
type MetricSamples struct {
	TotalEvents float64
	GoodEvents  float64
	Partial     bool
}

// ComplianceReport summarizes rolling SLO compliance, remaining error budget, and burn rate.
type ComplianceReport struct {
	DefinitionID                uuid.UUID `json:"definition_id"`
	ServiceID                   uuid.UUID `json:"service_id"`
	Name                        string    `json:"name"`
	SLIType                     string    `json:"sli_type"`
	WindowStart                 time.Time `json:"window_start"`
	WindowEnd                   time.Time `json:"window_end"`
	WindowDays                  int       `json:"window_days"`
	TargetPercent               float64   `json:"target_percent"`
	ObservedPercent             *float64  `json:"observed_percent,omitempty"`
	ErrorBudgetMinutes          float64   `json:"error_budget_minutes"`
	ErrorBudgetRemainingMinutes *float64  `json:"error_budget_remaining_minutes,omitempty"`
	ErrorBudgetConsumedPercent  *float64  `json:"error_budget_consumed_percent,omitempty"`
	BurnRate                    *float64  `json:"burn_rate,omitempty"`
	OutageMinutes               *float64  `json:"outage_minutes,omitempty"`
	DataStatus                  string    `json:"data_status"`
	Formula                     string    `json:"formula"`
	TimestampSource             string    `json:"timestamp_source"`
	ExclusionsApplied           []string  `json:"exclusions_applied"`
	Limitations                 []string  `json:"limitations"`
}

// MergeIntervals clips incident windows to [winStart, winEnd], filters excluded severities,
// merges overlaps, and returns total outage minutes.
func MergeIntervals(intervals []TimeInterval, winStart, winEnd time.Time, excluded map[string]bool) ([]TimeInterval, float64) {
	if !winEnd.After(winStart) {
		return nil, 0
	}
	clipped := make([]TimeInterval, 0, len(intervals))
	for _, iv := range intervals {
		if excluded[strings.ToLower(strings.TrimSpace(iv.Severity))] {
			continue
		}
		start := iv.Start
		end := iv.End
		if end.IsZero() || end.After(winEnd) {
			end = winEnd
		}
		if start.Before(winStart) {
			start = winStart
		}
		if end.After(start) {
			clipped = append(clipped, TimeInterval{Start: start, End: end, Severity: iv.Severity})
		}
	}
	if len(clipped) == 0 {
		return nil, 0
	}

	sort.Slice(clipped, func(i, j int) bool {
		if clipped[i].Start.Equal(clipped[j].Start) {
			return clipped[i].End.Before(clipped[j].End)
		}
		return clipped[i].Start.Before(clipped[j].Start)
	})

	merged := []TimeInterval{clipped[0]}
	for _, cur := range clipped[1:] {
		last := &merged[len(merged)-1]
		if !cur.Start.After(last.End) {
			if cur.End.After(last.End) {
				last.End = cur.End
			}
			continue
		}
		merged = append(merged, cur)
	}

	var totalMinutes float64
	for _, iv := range merged {
		totalMinutes += iv.End.Sub(iv.Start).Minutes()
	}
	return merged, round4(totalMinutes)
}

// ComputeCompliance deterministically calculates rolling SLO compliance and error budget metrics.
func ComputeCompliance(
	def Definition,
	winEnd time.Time,
	samples *MetricSamples,
	rawIntervals []TimeInterval,
) ComplianceReport {
	end := winEnd.UTC()
	start := end.Add(-time.Duration(def.WindowDays) * 24 * time.Hour)
	windowMinutes := float64(def.WindowDays * 24 * 60)
	budgetFraction := 1.0 - (def.TargetPercent / 100.0)
	budgetMinutes := round4(windowMinutes * budgetFraction)

	exclSet := make(map[string]bool, len(def.ExcludedSeverities))
	for _, s := range def.ExcludedSeverities {
		exclSet[strings.ToLower(strings.TrimSpace(s))] = true
	}

	report := ComplianceReport{
		DefinitionID:       def.ID,
		ServiceID:          def.ServiceID,
		Name:               def.Name,
		SLIType:            def.SLIType,
		WindowStart:        start,
		WindowEnd:          end,
		WindowDays:         def.WindowDays,
		TargetPercent:      def.TargetPercent,
		ErrorBudgetMinutes: budgetMinutes,
		ExclusionsApplied:  def.ExcludedSeverities,
		Limitations:        []string{},
	}

	switch def.SLIType {
	case SLIIncidentFreeTime:
		report.Formula = "((window_minutes - merged_outage_minutes) / window_minutes) * 100"
		report.TimestampSource = "PostgreSQL incidents.opened_at .. COALESCE(resolved_at, closed_at, window_end)"
		_, outageMin := MergeIntervals(rawIntervals, start, end, exclSet)
		goodMin := math.Max(0, windowMinutes-outageMin)
		obs := round4((goodMin / windowMinutes) * 100.0)
		report.ObservedPercent = &obs
		report.OutageMinutes = &outageMin
		report.DataStatus = DataStatusOK
		report.Limitations = append(report.Limitations,
			"Reflects recorded incidents only; unalerted failures outside IncidentIQ are excluded.",
		)
		applyBudgetStats(&report, obs, budgetFraction, budgetMinutes)

	case SLIAvailability, SLILatencyP99:
		if def.SLIType == SLIAvailability {
			report.Formula = "(good_requests / total_requests) * 100"
		} else {
			report.Formula = fmt.Sprintf("(requests_under_%dms / total_requests) * 100", def.LatencyThresholdMs)
		}
		report.TimestampSource = "Prometheus rolling metric query"
		if samples == nil || samples.TotalEvents <= 0 || samples.GoodEvents < 0 || samples.GoodEvents > samples.TotalEvents {
			report.DataStatus = DataStatusInsufficientData
			report.Limitations = append(report.Limitations,
				"No metric samples available for the evaluation window; insufficient data to verify compliance.",
			)
			return report
		}
		obs := round4((samples.GoodEvents / samples.TotalEvents) * 100.0)
		report.ObservedPercent = &obs
		if samples.Partial {
			report.DataStatus = DataStatusPartial
		} else {
			report.DataStatus = DataStatusOK
		}
		applyBudgetStats(&report, obs, budgetFraction, budgetMinutes)
	}

	return report
}

func applyBudgetStats(report *ComplianceReport, observedPercent, budgetFraction, budgetMinutes float64) {
	if budgetFraction <= 0 {
		consumed := 0.0
		if observedPercent < 100.0 {
			consumed = 100.0
		}
		rem := 0.0
		burn := consumed / 100.0
		report.ErrorBudgetConsumedPercent = &consumed
		report.ErrorBudgetRemainingMinutes = &rem
		report.BurnRate = &burn
		return
	}

	failureFraction := math.Max(0, 1.0-(observedPercent/100.0))
	burnRate := round4(failureFraction / budgetFraction)
	consumedPct := round4(burnRate * 100.0)
	remainingMin := round4(budgetMinutes - (budgetMinutes * burnRate))

	report.BurnRate = &burnRate
	report.ErrorBudgetConsumedPercent = &consumedPct
	report.ErrorBudgetRemainingMinutes = &remainingMin
}

// Service evaluates persisted SLO definitions against PostgreSQL incident history and optional telemetry samplers.
type Service struct {
	pool *pgxpool.Pool
	repo *Repository
}

// NewService constructs an SLO evaluation Service.
func NewService(pool *pgxpool.Pool, repo *Repository) *Service {
	return &Service{pool: pool, repo: repo}
}

// EvaluateDefinition loads one SLO definition and computes its rolling compliance report at now.
func (s *Service) EvaluateDefinition(ctx context.Context, orgID, sloID uuid.UUID, now time.Time) (ComplianceReport, error) {
	def, err := s.repo.GetDefinition(ctx, orgID, sloID)
	if err != nil {
		return ComplianceReport{}, err
	}
	return s.evaluateDef(ctx, orgID, def, now)
}

// ListComplianceReports computes rolling compliance reports for all SLO definitions in orgID.
func (s *Service) ListComplianceReports(ctx context.Context, orgID uuid.UUID, serviceID *uuid.UUID, now time.Time) ([]ComplianceReport, error) {
	defs, err := s.repo.ListDefinitions(ctx, orgID, serviceID)
	if err != nil {
		return nil, err
	}
	reports := make([]ComplianceReport, 0, len(defs))
	for _, def := range defs {
		rep, err := s.evaluateDef(ctx, orgID, def, now)
		if err != nil {
			return nil, err
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func (s *Service) evaluateDef(ctx context.Context, orgID uuid.UUID, def Definition, now time.Time) (ComplianceReport, error) {
	end := now.UTC()
	start := end.Add(-time.Duration(def.WindowDays) * 24 * time.Hour)

	var intervals []TimeInterval
	if def.SLIType == SLIIncidentFreeTime {
		rows, err := s.pool.Query(ctx, `
			SELECT opened_at, COALESCE(resolved_at, closed_at, $4) AS ended_at, severity
			FROM incidents
			WHERE organization_id = $1
			  AND service_id = $2
			  AND opened_at <= $4
			  AND COALESCE(resolved_at, closed_at, $4) >= $3
		`, orgID, def.ServiceID, start, end)
		if err != nil {
			return ComplianceReport{}, fmt.Errorf("query incidents for slo window: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var iv TimeInterval
			if err := rows.Scan(&iv.Start, &iv.End, &iv.Severity); err != nil {
				return ComplianceReport{}, err
			}
			intervals = append(intervals, iv)
		}
		if err := rows.Err(); err != nil {
			return ComplianceReport{}, err
		}
	}

	return ComputeCompliance(def, end, nil, intervals), nil
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
