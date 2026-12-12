package analytics

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/slo"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TrendBucket represents one UTC day's incident volume.
type TrendBucket struct {
	Date                string `json:"date"`
	TotalCount          int    `json:"total_count"`
	CriticalOrHighCount int    `json:"critical_or_high_count"`
}

// ServiceReliabilitySummary summarizes recorded incident counts and response times for a service.
type ServiceReliabilitySummary struct {
	ServiceID     uuid.UUID `json:"service_id"`
	ServiceSlug   string    `json:"service_slug"`
	ServiceName   string    `json:"service_name"`
	IncidentCount int       `json:"incident_count"`
	ActiveCount   int       `json:"active_count"`
	MTTASeconds   *float64  `json:"mtta_seconds,omitempty"`
	MTTRSeconds   *float64  `json:"mttr_seconds,omitempty"`
}

// ReliabilityReport aggregates lifecycle metrics, incident trends, per-service summaries, and SLO compliance.
type ReliabilityReport struct {
	OrganizationID uuid.UUID                   `json:"organization_id"`
	WindowStart    time.Time                   `json:"window_start"`
	WindowEnd      time.Time                   `json:"window_end"`
	WindowDays     int                         `json:"window_days"`
	Lifecycle      LifecycleMetrics            `json:"lifecycle"`
	BySeverity     map[string]int              `json:"by_severity"`
	DailyTrend     []TrendBucket               `json:"daily_trend"`
	ByService      []ServiceReliabilitySummary `json:"by_service"`
	SLOCompliance  []slo.ComplianceReport      `json:"slo_compliance"`
	Limitations    []string                    `json:"limitations"`
}

// Repository builds tenant-scoped incident analytics and reliability reports from PostgreSQL.
type Repository struct {
	pool    *pgxpool.Pool
	svcRepo *services.Repository
	sloSvc  *slo.Service
}

// NewRepository constructs an analytics Repository.
func NewRepository(pool *pgxpool.Pool, svcRepo *services.Repository, sloSvc *slo.Service) *Repository {
	return &Repository{pool: pool, svcRepo: svcRepo, sloSvc: sloSvc}
}

// BuildReliabilityReport computes MTTD/MTTA/MTTR, trends, service reliability, and SLO compliance over windowDays.
func (r *Repository) BuildReliabilityReport(
	ctx context.Context,
	orgID uuid.UUID,
	windowDays int,
	serviceID *uuid.UUID,
	now time.Time,
) (ReliabilityReport, error) {
	if windowDays <= 0 {
		windowDays = 30
	}
	if windowDays > 90 {
		windowDays = 90
	}
	end := now.UTC()
	start := end.Add(-time.Duration(windowDays) * 24 * time.Hour)

	var (
		records []IncidentRecord
		err     error
	)
	if serviceID != nil {
		records, err = r.queryIncidentRecords(ctx, `
			SELECT i.id, i.service_id, i.severity, i.status,
				MIN(ae.source_timestamp) AS earliest_alert_ts,
				i.opened_at, i.acknowledged_at, i.resolved_at, i.closed_at
			FROM incidents i
			LEFT JOIN incident_alerts ia ON ia.organization_id = i.organization_id AND ia.incident_id = i.id
			LEFT JOIN alert_events ae ON ae.organization_id = ia.organization_id AND ae.id = ia.alert_event_id
			WHERE i.organization_id = $1 AND i.service_id = $2 AND i.opened_at >= $3 AND i.opened_at <= $4
			GROUP BY i.id
			ORDER BY i.opened_at ASC
		`, orgID, *serviceID, start, end)
	} else {
		records, err = r.queryIncidentRecords(ctx, `
			SELECT i.id, i.service_id, i.severity, i.status,
				MIN(ae.source_timestamp) AS earliest_alert_ts,
				i.opened_at, i.acknowledged_at, i.resolved_at, i.closed_at
			FROM incidents i
			LEFT JOIN incident_alerts ia ON ia.organization_id = i.organization_id AND ia.incident_id = i.id
			LEFT JOIN alert_events ae ON ae.organization_id = ia.organization_id AND ae.id = ia.alert_event_id
			WHERE i.organization_id = $1 AND i.opened_at >= $2 AND i.opened_at <= $3
			GROUP BY i.id
			ORDER BY i.opened_at ASC
		`, orgID, start, end)
	}
	if err != nil {
		return ReliabilityReport{}, err
	}

	bySeverity := map[string]int{
		incidents.SeverityCritical:      0,
		incidents.SeverityHigh:          0,
		incidents.SeverityMedium:        0,
		incidents.SeverityLow:           0,
		incidents.SeverityInformational: 0,
	}
	trendMap := make(map[string]*TrendBucket)
	perSvcRecords := make(map[uuid.UUID][]IncidentRecord)

	for _, rec := range records {
		bySeverity[rec.Severity]++
		day := rec.OpenedAt.UTC().Format("2006-01-02")
		bucket, ok := trendMap[day]
		if !ok {
			bucket = &TrendBucket{Date: day}
			trendMap[day] = bucket
		}
		bucket.TotalCount++
		if rec.Severity == incidents.SeverityCritical || rec.Severity == incidents.SeverityHigh {
			bucket.CriticalOrHighCount++
		}
		if rec.ServiceID != nil {
			perSvcRecords[*rec.ServiceID] = append(perSvcRecords[*rec.ServiceID], rec)
		}
	}

	dailyTrend := make([]TrendBucket, 0, len(trendMap))
	for _, b := range trendMap {
		dailyTrend = append(dailyTrend, *b)
	}
	sort.Slice(dailyTrend, func(i, j int) bool {
		return dailyTrend[i].Date < dailyTrend[j].Date
	})

	svcIndex := make(map[uuid.UUID]services.Service)
	if r.svcRepo != nil {
		if svcs, svcErr := r.svcRepo.ListServices(ctx, orgID, 200, 0); svcErr == nil {
			for _, s := range svcs {
				svcIndex[s.ID] = s
			}
		}
	}

	byService := make([]ServiceReliabilitySummary, 0, len(perSvcRecords))
	for sid, recs := range perSvcRecords {
		svcMeta := svcIndex[sid]
		m := ComputeLifecycleMetrics(recs)
		byService = append(byService, ServiceReliabilitySummary{
			ServiceID:     sid,
			ServiceSlug:   svcMeta.Slug,
			ServiceName:   svcMeta.Name,
			IncidentCount: m.TotalIncidents,
			ActiveCount:   m.ActiveIncidents,
			MTTASeconds:   m.MTTASeconds,
			MTTRSeconds:   m.MTTRSeconds,
		})
	}
	sort.Slice(byService, func(i, j int) bool {
		return byService[i].ServiceSlug < byService[j].ServiceSlug
	})

	sloReports := []slo.ComplianceReport{}
	if r.sloSvc != nil {
		if reps, sloErr := r.sloSvc.ListComplianceReports(ctx, orgID, serviceID, end); sloErr == nil && reps != nil {
			sloReports = reps
		}
	}

	return ReliabilityReport{
		OrganizationID: orgID,
		WindowStart:    start,
		WindowEnd:      end,
		WindowDays:     windowDays,
		Lifecycle:      ComputeLifecycleMetrics(records),
		BySeverity:     bySeverity,
		DailyTrend:     dailyTrend,
		ByService:      byService,
		SLOCompliance:  sloReports,
		Limitations: []string{
			"Metrics reflect recorded IncidentIQ alert and lifecycle timestamps only; unrecorded incidents or unconfigured Prometheus metrics are marked insufficient_data rather than assumed healthy.",
		},
	}, nil
}

func (r *Repository) queryIncidentRecords(ctx context.Context, query string, args ...any) ([]IncidentRecord, error) {
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query analytics incidents: %w", err)
	}
	defer rows.Close()

	out := make([]IncidentRecord, 0)
	for rows.Next() {
		var rec IncidentRecord
		if err := rows.Scan(
			&rec.ID, &rec.ServiceID, &rec.Severity, &rec.Status,
			&rec.EarliestAlertTimestamp, &rec.OpenedAt, &rec.AcknowledgedAt,
			&rec.ResolvedAt, &rec.ClosedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
