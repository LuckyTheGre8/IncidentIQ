package slo

import (
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
)

func almostEqual(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func TestComputeComplianceHandComputedIncidentFreeTime(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	def := Definition{
		ID:                 uuid.New(),
		ServiceID:          uuid.New(),
		Name:               "checkout-uptime-30d",
		SLIType:            SLIIncidentFreeTime,
		TargetPercent:      99.9,
		WindowDays:         30,
		ExcludedSeverities: []string{"informational"},
	}

	// 30 days = 43200 minutes; 99.9% budget = 43.2 minutes.
	// Incident 1: 20m, Incident 2: overlaps 10m and extends 1.6m => merged downtime = 21.6m (50% budget).
	// Incident 3: informational (60m) => excluded.
	intervals := []TimeInterval{
		{
			Start:    now.Add(-2 * time.Hour),
			End:      now.Add(-2*time.Hour + 20*time.Minute),
			Severity: "critical",
		},
		{
			Start:    now.Add(-2*time.Hour + 10*time.Minute),
			End:      now.Add(-2*time.Hour + 21*time.Minute + 36*time.Second),
			Severity: "high",
		},
		{
			Start:    now.Add(-5 * time.Hour),
			End:      now.Add(-4 * time.Hour),
			Severity: "informational",
		},
	}

	rep := ComputeCompliance(def, now, nil, intervals)
	if rep.DataStatus != DataStatusOK || rep.ObservedPercent == nil || rep.BurnRate == nil || rep.ErrorBudgetRemainingMinutes == nil {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if !almostEqual(rep.ErrorBudgetMinutes, 43.2, 0.01) {
		t.Fatalf("expected budget 43.2m, got %v", rep.ErrorBudgetMinutes)
	}
	if !almostEqual(*rep.ObservedPercent, 99.95, 0.001) {
		t.Fatalf("expected observed 99.95%%, got %v", *rep.ObservedPercent)
	}
	if !almostEqual(*rep.BurnRate, 0.5, 0.001) {
		t.Fatalf("expected burn_rate 0.5, got %v", *rep.BurnRate)
	}
	if !almostEqual(*rep.ErrorBudgetRemainingMinutes, 21.6, 0.01) {
		t.Fatalf("expected remaining 21.6m, got %v", *rep.ErrorBudgetRemainingMinutes)
	}
}

func TestMergeIntervalsClipsWindowBoundaries(t *testing.T) {
	winEnd := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	winStart := winEnd.Add(-24 * time.Hour)

	intervals := []TimeInterval{
		{
			Start:    winStart.Add(-1 * time.Hour), // started before window
			End:      winStart.Add(15 * time.Minute),
			Severity: "high",
		},
		{
			Start:    winEnd.Add(-10 * time.Minute), // still open (zero End)
			Severity: "critical",
		},
	}

	merged, totalMin := MergeIntervals(intervals, winStart, winEnd, map[string]bool{})
	if len(merged) != 2 || !almostEqual(totalMin, 25.0, 0.001) {
		t.Fatalf("expected 2 clipped intervals totaling 25m, got len=%d total=%v", len(merged), totalMin)
	}
}

func TestComputeComplianceMissingDataNeverImpliesHealthy(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	def := Definition{
		ID:            uuid.New(),
		ServiceID:     uuid.New(),
		Name:          "api-availability",
		SLIType:       SLIAvailability,
		TargetPercent: 99.9,
		WindowDays:    7,
	}

	repNil := ComputeCompliance(def, now, nil, nil)
	if repNil.DataStatus != DataStatusInsufficientData || repNil.ObservedPercent != nil {
		t.Fatalf("expected insufficient_data and nil observed_percent when samples nil, got %+v", repNil)
	}

	repZero := ComputeCompliance(def, now, &MetricSamples{TotalEvents: 0, GoodEvents: 0}, nil)
	if repZero.DataStatus != DataStatusInsufficientData || repZero.ObservedPercent != nil {
		t.Fatalf("expected insufficient_data for zero samples, got %+v", repZero)
	}

	repOK := ComputeCompliance(def, now, &MetricSamples{TotalEvents: 1000, GoodEvents: 995}, nil)
	if repOK.DataStatus != DataStatusOK || repOK.ObservedPercent == nil || !almostEqual(*repOK.ObservedPercent, 99.5, 0.001) {
		t.Fatalf("expected 99.5%% ok report, got %+v", repOK)
	}
}
