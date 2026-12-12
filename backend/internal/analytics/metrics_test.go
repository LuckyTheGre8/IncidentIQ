package analytics

import (
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestComputeLifecycleMetricsHandComputedFixtures(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	alert1 := t0
	opened1 := t0.Add(60 * time.Second)
	ack1 := t0.Add(180 * time.Second)
	res1 := t0.Add(600 * time.Second)

	alert2 := t0.Add(10 * time.Minute)
	opened2 := alert2.Add(120 * time.Second)
	ack2 := opened2.Add(360 * time.Second)

	metrics := ComputeLifecycleMetrics([]IncidentRecord{
		{
			ID:                     uuid.New(),
			Severity:               "high",
			Status:                 "resolved",
			EarliestAlertTimestamp: &alert1,
			OpenedAt:               opened1,
			AcknowledgedAt:         &ack1,
			ResolvedAt:             &res1,
		},
		{
			ID:                     uuid.New(),
			Severity:               "critical",
			Status:                 "acknowledged",
			EarliestAlertTimestamp: &alert2,
			OpenedAt:               opened2,
			AcknowledgedAt:         &ack2,
		},
	})

	if metrics.TotalIncidents != 2 || metrics.ActiveIncidents != 1 || metrics.ResolvedOrClosedIncidents != 1 {
		t.Fatalf("unexpected incident counts: %+v", metrics)
	}
	if metrics.MTTDSampleCount != 2 || metrics.MTTASampleCount != 2 || metrics.MTTRSampleCount != 1 {
		t.Fatalf("unexpected sample counts: %+v", metrics)
	}
	// MTTD = mean(60, 120) = 90s; MTTA = mean(120, 360) = 240s; MTTR = 540s.
	if metrics.MTTDSeconds == nil || math.Abs(*metrics.MTTDSeconds-90) > 0.01 {
		t.Fatalf("expected MTTD=90s, got %v", metrics.MTTDSeconds)
	}
	if metrics.MTTASeconds == nil || math.Abs(*metrics.MTTASeconds-240) > 0.01 {
		t.Fatalf("expected MTTA=240s, got %v", metrics.MTTASeconds)
	}
	if metrics.MTTRSeconds == nil || math.Abs(*metrics.MTTRSeconds-540) > 0.01 {
		t.Fatalf("expected MTTR=540s, got %v", metrics.MTTRSeconds)
	}
}

func TestComputeLifecycleMetricsTimestampEdgeCases(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	futureAlert := t0.Add(30 * time.Second)
	skewedAck := t0.Add(-10 * time.Second)

	metrics := ComputeLifecycleMetrics([]IncidentRecord{
		{
			ID:                     uuid.New(),
			Severity:               "medium",
			Status:                 "open",
			EarliestAlertTimestamp: nil, // missing alert timestamp
			OpenedAt:               t0,
		},
		{
			ID:                     uuid.New(),
			Severity:               "high",
			Status:                 "acknowledged",
			EarliestAlertTimestamp: &futureAlert, // clock skew: alert after opened_at
			OpenedAt:               t0,
			AcknowledgedAt:         &skewedAck, // clock skew: ack before opened_at
		},
	})

	if metrics.MissingAlertSourceCount != 1 {
		t.Fatalf("expected MissingAlertSourceCount=1, got %d", metrics.MissingAlertSourceCount)
	}
	if metrics.ExcludedSkewCount != 2 {
		t.Fatalf("expected ExcludedSkewCount=2, got %d", metrics.ExcludedSkewCount)
	}
	if metrics.MTTDSeconds != nil || metrics.MTTASeconds != nil || metrics.MTTRSeconds != nil {
		t.Fatalf("expected nil metrics when all timestamps missing or skewed, got %+v", metrics)
	}
}
