package incidents_test

import (
	"errors"
	"testing"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
)

func TestStateMachineTransitionMatrix(t *testing.T) {
	valid := []struct {
		from string
		to   string
	}{
		{incidents.StatusOpen, incidents.StatusAcknowledged},
		{incidents.StatusOpen, incidents.StatusInvestigating},
		{incidents.StatusOpen, incidents.StatusResolved},
		{incidents.StatusAcknowledged, incidents.StatusInvestigating},
		{incidents.StatusAcknowledged, incidents.StatusResolved},
		{incidents.StatusInvestigating, incidents.StatusResolved},
		{incidents.StatusResolved, incidents.StatusOpen},
		{incidents.StatusResolved, incidents.StatusClosed},
	}

	for _, tc := range valid {
		if err := incidents.ValidateTransition(tc.from, tc.to); err != nil {
			t.Fatalf("expected valid transition %s -> %s, got %v", tc.from, tc.to, err)
		}
	}

	invalid := []struct {
		from    string
		to      string
		wantErr error
	}{
		{incidents.StatusOpen, incidents.StatusClosed, incidents.ErrInvalidTransition},
		{incidents.StatusAcknowledged, incidents.StatusClosed, incidents.ErrInvalidTransition},
		{incidents.StatusInvestigating, incidents.StatusClosed, incidents.ErrInvalidTransition},
		{incidents.StatusAcknowledged, incidents.StatusOpen, incidents.ErrInvalidTransition},
		{incidents.StatusInvestigating, incidents.StatusOpen, incidents.ErrInvalidTransition},
		{incidents.StatusClosed, incidents.StatusOpen, incidents.ErrInvalidTransition},
		{incidents.StatusClosed, incidents.StatusResolved, incidents.ErrInvalidTransition},
		{incidents.StatusOpen, incidents.StatusOpen, incidents.ErrInvalidTransition},
		{incidents.StatusOpen, "banana", incidents.ErrInvalidStatus},
		{"unknown", incidents.StatusResolved, incidents.ErrInvalidStatus},
	}

	for _, tc := range invalid {
		err := incidents.ValidateTransition(tc.from, tc.to)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("transition %s -> %s: expected error %v, got %v", tc.from, tc.to, tc.wantErr, err)
		}
	}
}

func TestSeverityMappingPolicyAndEscalation(t *testing.T) {
	policy := incidents.DefaultSeverityMappingConfig()
	policy.RuleOverrides = map[string]string{
		"DemoDatabaseDeadlock": incidents.SeverityCritical,
	}

	if got := incidents.MapAlertSeverity(policy, "DemoDatabaseDeadlock", "warning", "standard"); got != incidents.SeverityCritical {
		t.Fatalf("expected rule override critical, got %q", got)
	}
	if got := incidents.MapAlertSeverity(policy, "DemoSlowQuery", "warn", "standard"); got != incidents.SeverityMedium {
		t.Fatalf("expected warning->medium, got %q", got)
	}
	if got := incidents.MapAlertSeverity(policy, "DemoUnlabeled", "", "critical"); got != incidents.SeverityHigh {
		t.Fatalf("expected critical service tier default elevation to high, got %q", got)
	}
	if got := incidents.MapAlertSeverity(policy, "DemoNotice", "info", "critical"); got != incidents.SeverityInformational {
		t.Fatalf("expected info label preserved as informational, got %q", got)
	}

	ranks := []int{
		incidents.SeverityRank(incidents.SeverityCritical),
		incidents.SeverityRank(incidents.SeverityHigh),
		incidents.SeverityRank(incidents.SeverityMedium),
		incidents.SeverityRank(incidents.SeverityLow),
		incidents.SeverityRank(incidents.SeverityInformational),
	}
	for i := 0; i < len(ranks)-1; i++ {
		if ranks[i] <= ranks[i+1] {
			t.Fatalf("severity ranks not strictly ordered: %v", ranks)
		}
	}
}
