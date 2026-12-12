package analytics

import (
	"math"
	"time"

	"github.com/google/uuid"
)

// IncidentRecord holds authoritative database timestamps used for reliability calculations.
// Display/summary text is intentionally excluded.
type IncidentRecord struct {
	ID                     uuid.UUID
	ServiceID              *uuid.UUID
	Severity               string
	Status                 string
	EarliestAlertTimestamp *time.Time
	OpenedAt               time.Time
	AcknowledgedAt         *time.Time
	ResolvedAt             *time.Time
	ClosedAt               *time.Time
}

// LifecycleMetrics summarizes MTTD, MTTA, and MTTR computed strictly from lifecycle timestamps.
type LifecycleMetrics struct {
	TotalIncidents            int               `json:"total_incidents"`
	ActiveIncidents           int               `json:"active_incidents"`
	ResolvedOrClosedIncidents int               `json:"resolved_or_closed_incidents"`
	MTTDSeconds               *float64          `json:"mttd_seconds,omitempty"`
	MTTASeconds               *float64          `json:"mtta_seconds,omitempty"`
	MTTRSeconds               *float64          `json:"mttr_seconds,omitempty"`
	MTTDSampleCount           int               `json:"mttd_sample_count"`
	MTTASampleCount           int               `json:"mtta_sample_count"`
	MTTRSampleCount           int               `json:"mttr_sample_count"`
	MissingAlertSourceCount   int               `json:"missing_alert_source_count"`
	ExcludedSkewCount         int               `json:"excluded_skew_count"`
	Formulas                  map[string]string `json:"formulas"`
	TimestampSources          map[string]string `json:"timestamp_sources"`
}

// ComputeLifecycleMetrics calculates mean time to detect, acknowledge, and resolve.
func ComputeLifecycleMetrics(records []IncidentRecord) LifecycleMetrics {
	out := LifecycleMetrics{
		TotalIncidents: len(records),
		Formulas: map[string]string{
			"mttd": "mean(incidents.opened_at - min(alert_events.source_timestamp)) for linked alerts where source_timestamp <= opened_at",
			"mtta": "mean(incidents.acknowledged_at - incidents.opened_at) where acknowledged_at >= opened_at",
			"mttr": "mean(COALESCE(incidents.resolved_at, incidents.closed_at) - incidents.opened_at) where resolution >= opened_at",
		},
		TimestampSources: map[string]string{
			"mttd": "PostgreSQL alert_events.source_timestamp & incidents.opened_at",
			"mtta": "PostgreSQL incidents.opened_at & incidents.acknowledged_at",
			"mttr": "PostgreSQL incidents.opened_at & incidents.resolved_at / closed_at",
		},
	}

	var mttdSum, mttaSum, mttrSum float64
	for _, rec := range records {
		if rec.Status == "resolved" || rec.Status == "closed" {
			out.ResolvedOrClosedIncidents++
		} else {
			out.ActiveIncidents++
		}

		// MTTD
		if rec.EarliestAlertTimestamp == nil {
			out.MissingAlertSourceCount++
		} else if rec.OpenedAt.Before(*rec.EarliestAlertTimestamp) {
			out.ExcludedSkewCount++
		} else {
			mttdSum += rec.OpenedAt.Sub(*rec.EarliestAlertTimestamp).Seconds()
			out.MTTDSampleCount++
		}

		// MTTA
		if rec.AcknowledgedAt != nil {
			if rec.AcknowledgedAt.Before(rec.OpenedAt) {
				out.ExcludedSkewCount++
			} else {
				mttaSum += rec.AcknowledgedAt.Sub(rec.OpenedAt).Seconds()
				out.MTTASampleCount++
			}
		}

		// MTTR: prefer resolved_at, fallback to closed_at.
		var endedAt *time.Time
		if rec.ResolvedAt != nil {
			endedAt = rec.ResolvedAt
		} else if rec.ClosedAt != nil {
			endedAt = rec.ClosedAt
		}
		if endedAt != nil {
			if endedAt.Before(rec.OpenedAt) {
				out.ExcludedSkewCount++
			} else {
				mttrSum += endedAt.Sub(rec.OpenedAt).Seconds()
				out.MTTRSampleCount++
			}
		}
	}

	if out.MTTDSampleCount > 0 {
		v := round2(mttdSum / float64(out.MTTDSampleCount))
		out.MTTDSeconds = &v
	}
	if out.MTTASampleCount > 0 {
		v := round2(mttaSum / float64(out.MTTASampleCount))
		out.MTTASeconds = &v
	}
	if out.MTTRSampleCount > 0 {
		v := round2(mttrSum / float64(out.MTTRSampleCount))
		out.MTTRSeconds = &v
	}
	return out
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
