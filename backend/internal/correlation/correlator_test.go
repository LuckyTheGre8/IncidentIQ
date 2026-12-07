package correlation_test

import (
	"strings"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
)

func TestNormalizeIdentityAndDeterministicReasons(t *testing.T) {
	id := correlation.NormalizeServiceIdentity(map[string]string{
		"service_name":                "Checkout-API",
		"deployment_environment_name": "DEMO",
		"k8s_cluster":                 "kind-local",
		"namespace":                   "Payments",
		"deployment_id":               "dep-99",
	}, nil)

	if id.ServiceSlug != "checkout-api" || id.Environment != "demo" || id.Cluster != "kind-local" || id.Namespace != "payments" || id.DeploymentID != "dep-99" {
		t.Fatalf("unexpected normalized identity: %+v", id)
	}

	svc := &services.Service{Slug: "orders-service", Environment: "production"}
	fallbackID := correlation.NormalizeServiceIdentity(map[string]string{}, svc)
	if fallbackID.ServiceSlug != "orders-service" || fallbackID.Environment != "production" {
		t.Fatalf("expected service fallback identity, got %+v", fallbackID)
	}

	rule1, reason1 := correlation.ExplainAlertCorrelation(incidents.GroupByFingerprint, id, "fp-1", 30*time.Minute)
	rule2, reason2 := correlation.ExplainAlertCorrelation(incidents.GroupByFingerprint, id, "fp-1", 30*time.Minute)
	if rule1 != rule2 || reason1 != reason2 || rule1 == "" || !strings.Contains(reason1, "checkout-api") {
		t.Fatalf("expected deterministic identical rule/reason, got %q / %q", rule1, reason1)
	}

	ruleSvc, reasonSvc := correlation.ExplainAlertCorrelation(incidents.GroupByServiceAlertName, id, "fp-1", 15*time.Minute)
	if ruleSvc != "alert_service_name_window" || !strings.Contains(reasonSvc, "15m0s") {
		t.Fatalf("unexpected service alertname rule/reason: %q / %q", ruleSvc, reasonSvc)
	}
}

func TestEvaluateDeploymentCandidateBoundariesAndDisclaimer(t *testing.T) {
	openedAt := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	rootID := uuid.New()
	neighborID := uuid.New()
	unrelatedID := uuid.New()
	neighbors := map[uuid.UUID]string{
		neighborID: `downstream dependency "orders-service" (observed)`,
	}
	cfg := correlation.DefaultChangeCorrelationConfig()

	// 1. Same-service deployment 10m before incident start -> matched, IsCausalProof=false.
	sameDeploy := correlation.DeploymentEvent{
		ID:          uuid.New(),
		ServiceID:   rootID,
		Environment: "demo",
		ChangeType:  "deployment",
		Version:     "v1.4.2",
		CommitSHA:   "abc1234",
		DeployedAt:  openedAt.Add(-10 * time.Minute),
	}
	fSame, ok := correlation.EvaluateDeploymentCandidate(openedAt, rootID, "checkout-api", "demo", neighbors, sameDeploy, cfg)
	if !ok {
		t.Fatal("expected same-service in-window deployment to correlate")
	}
	if fSame.IsCausalProof || fSame.ConfidenceLabel != correlation.ConfidenceCorrelated {
		t.Fatalf("expected correlated non-causal finding, got %+v", fSame)
	}
	if fSame.CorrelationType != correlation.TypeDeploymentProximity || !strings.Contains(fSame.Reason, "not proof of causation") {
		t.Fatalf("unexpected same-service finding metadata/reason: %+v", fSame)
	}

	// 2. Neighbor config_change 15m before start -> matched as config_change_proximity with lower score than same-service.
	neighborCfg := correlation.DeploymentEvent{
		ID:          uuid.New(),
		ServiceID:   neighborID,
		Environment: "demo",
		ChangeType:  "config_change",
		Version:     "cfg-42",
		DeployedAt:  openedAt.Add(-15 * time.Minute),
	}
	fNbr, ok := correlation.EvaluateDeploymentCandidate(openedAt, rootID, "checkout-api", "demo", neighbors, neighborCfg, cfg)
	if !ok || fNbr.CorrelationType != correlation.TypeConfigChangeProximity || fNbr.RuleName != "dependency_config_change_window_proximity" {
		t.Fatalf("expected dependency config_change finding, got ok=%v %+v", ok, fNbr)
	}
	if fNbr.IsCausalProof || fNbr.Score >= fSame.Score {
		t.Fatalf("expected neighbor score < same-service score and IsCausalProof=false, got same=%.2f nbr=%.2f", fSame.Score, fNbr.Score)
	}

	// 3. False-positive rejections: unrelated service, mismatched environment, outside lookback, too late after start.
	falsePositives := []struct {
		name string
		cand correlation.DeploymentEvent
	}{
		{
			name: "coincidental unrelated service deployment",
			cand: correlation.DeploymentEvent{ID: uuid.New(), ServiceID: unrelatedID, Environment: "demo", ChangeType: "deployment", Version: "v9", DeployedAt: openedAt.Add(-1 * time.Minute)},
		},
		{
			name: "mismatched environment deployment",
			cand: correlation.DeploymentEvent{ID: uuid.New(), ServiceID: rootID, Environment: "staging", ChangeType: "deployment", Version: "v1.4.2", DeployedAt: openedAt.Add(-2 * time.Minute)},
		},
		{
			name: "stale outside lookback window",
			cand: correlation.DeploymentEvent{ID: uuid.New(), ServiceID: rootID, Environment: "demo", ChangeType: "deployment", Version: "v1.0.0", DeployedAt: openedAt.Add(-90 * time.Minute)},
		},
		{
			name: "too far after incident start",
			cand: correlation.DeploymentEvent{ID: uuid.New(), ServiceID: rootID, Environment: "demo", ChangeType: "deployment", Version: "v1.4.9", DeployedAt: openedAt.Add(15 * time.Minute)},
		},
	}
	for _, tc := range falsePositives {
		if f, matched := correlation.EvaluateDeploymentCandidate(openedAt, rootID, "checkout-api", "demo", neighbors, tc.cand, cfg); matched {
			t.Fatalf("%s unexpectedly correlated: %+v", tc.name, f)
		}
	}
}
