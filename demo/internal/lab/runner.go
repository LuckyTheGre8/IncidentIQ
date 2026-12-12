package lab

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// ScenarioSpec defines a repeatable failure scenario with trigger, detection expectation, and recovery.
type ScenarioSpec struct {
	ID                      string
	Name                    string
	Description             string
	ExpectedDetectionRule   string
	ExpectedIncidentSummary string
	ExpectedEvidenceSources []string
	RecoveryProcedure       string
	Trigger                 func(ctx context.Context, targets DemoTargets, client *http.Client) error
	Recover                 func(ctx context.Context, targets DemoTargets, client *http.Client) error
}

// DemoTargets identifies isolated demo endpoints for scenario execution.
type DemoTargets struct {
	Environment      string
	CheckoutBaseURL  string
	OrdersBaseURL    string
	RequestsPerBurst int
}

// ScenarioRunResult records baseline, fault-window, and post-recovery verification metrics.
type ScenarioRunResult struct {
	ScenarioID       string     `json:"scenario_id"`
	ExpectedRule     string     `json:"expected_detection_rule"`
	BaselineTraffic  LoadReport `json:"baseline_traffic"`
	FaultTraffic     LoadReport `json:"fault_traffic"`
	RecoveryTraffic  LoadReport `json:"recovery_traffic"`
	RecoveryVerified bool       `json:"recovery_verified"`
	CompletedAt      time.Time  `json:"completed_at"`
}

// ScenarioRunner executes scenarios strictly against validated demo targets and always clears faults on exit.
type ScenarioRunner struct {
	targets DemoTargets
	client  *http.Client
	specs   map[string]ScenarioSpec
}

// NewScenarioRunner builds a safety-gated runner for registered scenarios.
func NewScenarioRunner(targets DemoTargets, client *http.Client, specs ...ScenarioSpec) (*ScenarioRunner, error) {
	if err := ValidateDemoTarget(targets.CheckoutBaseURL, targets.Environment); err != nil {
		return nil, fmt.Errorf("checkout target rejected: %w", err)
	}
	if err := ValidateDemoTarget(targets.OrdersBaseURL, targets.Environment); err != nil {
		return nil, fmt.Errorf("orders target rejected: %w", err)
	}
	if targets.RequestsPerBurst <= 0 {
		targets.RequestsPerBurst = 10
	}
	if client == nil {
		client = &http.Client{Timeout: MaxRequestTimeout}
	}
	m := make(map[string]ScenarioSpec, len(specs))
	for _, s := range specs {
		m[s.ID] = s
	}
	return &ScenarioRunner{targets: targets, client: client, specs: m}, nil
}

// ListSpecs returns all registered scenarios.
func (r *ScenarioRunner) ListSpecs() []ScenarioSpec {
	out := make([]ScenarioSpec, 0, len(r.specs))
	for _, s := range r.specs {
		out = append(out, s)
	}
	return out
}

// Run executes baseline traffic -> fault trigger -> fault traffic -> guaranteed recovery -> recovery traffic.
func (r *ScenarioRunner) Run(ctx context.Context, scenarioID string) (ScenarioRunResult, error) {
	spec, ok := r.specs[scenarioID]
	if !ok {
		return ScenarioRunResult{}, fmt.Errorf("unknown scenario %q", scenarioID)
	}

	loadCfg := LoadConfig{
		TargetBaseURL:     r.targets.CheckoutBaseURL,
		Environment:       r.targets.Environment,
		Requests:          r.targets.RequestsPerBurst,
		RequestsPerSecond: 25,
		Timeout:           MaxRequestTimeout,
	}

	baseline, err := RunTraffic(ctx, loadCfg, r.client)
	if err != nil {
		return ScenarioRunResult{}, fmt.Errorf("baseline traffic: %w", err)
	}

	// Ensure recovery runs even if fault trigger or burst fails.
	defer func() {
		if spec.Recover != nil {
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = spec.Recover(recCtx, r.targets, r.client)
		}
	}()

	if spec.Trigger != nil {
		if err := spec.Trigger(ctx, r.targets, r.client); err != nil {
			return ScenarioRunResult{}, fmt.Errorf("trigger fault: %w", err)
		}
	}

	faultReport, err := RunTraffic(ctx, loadCfg, r.client)
	if err != nil {
		return ScenarioRunResult{}, fmt.Errorf("fault traffic: %w", err)
	}

	if spec.Recover != nil {
		if err := spec.Recover(ctx, r.targets, r.client); err != nil {
			return ScenarioRunResult{}, fmt.Errorf("recover scenario: %w", err)
		}
	}

	recoveryReport, err := RunTraffic(ctx, loadCfg, r.client)
	if err != nil {
		return ScenarioRunResult{}, fmt.Errorf("recovery verification traffic: %w", err)
	}

	return ScenarioRunResult{
		ScenarioID:       spec.ID,
		ExpectedRule:     spec.ExpectedDetectionRule,
		BaselineTraffic:  baseline,
		FaultTraffic:     faultReport,
		RecoveryTraffic:  recoveryReport,
		RecoveryVerified: recoveryReport.Succeeded == recoveryReport.TotalSent && recoveryReport.TotalSent > 0,
		CompletedAt:      time.Now().UTC(),
	}, nil
}
