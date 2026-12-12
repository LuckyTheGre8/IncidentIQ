package alerts

import "testing"

func TestMatchesLabels(t *testing.T) {
	target := map[string]string{
		"alertname":    "HighErrorRate",
		"service_name": "checkout-api",
		"environment":  "demo",
	}

	if !MatchesLabels(nil, target) {
		t.Fatal("empty matcher should match any target")
	}
	if !MatchesLabels(map[string]string{"service_name": "checkout-api", "environment": "demo"}, target) {
		t.Fatal("expected subset labels to match target")
	}
	if !MatchesLabels(map[string]string{"service_name": " checkout-api "}, target) {
		t.Fatal("expected whitespace-trimmed label to match target")
	}
	if MatchesLabels(map[string]string{"service_name": "payments-api"}, target) {
		t.Fatal("mismatched label value should not match")
	}
	if MatchesLabels(map[string]string{"service_name": "checkout-api"}, nil) {
		t.Fatal("non-empty matcher should not match nil target")
	}
}

func TestIsCriticalAndSecuritySignals(t *testing.T) {
	criticalCases := []string{"critical", "CRITICAL", "crit", "p1"}
	for _, sev := range criticalCases {
		if !IsCriticalSignal(AlertEvent{Severity: sev}) {
			t.Fatalf("expected severity %q to be treated as critical", sev)
		}
	}
	for _, sev := range []string{"high", "medium", "low", "informational", ""} {
		if IsCriticalSignal(AlertEvent{Severity: sev}) {
			t.Fatalf("did not expect severity %q to be critical", sev)
		}
	}

	if !IsSecurityOrSafetySignal(AlertEvent{Labels: map[string]string{"category": "security"}}) {
		t.Fatal("expected category=security to be flagged as security/safety")
	}
	if !IsSecurityOrSafetySignal(AlertEvent{Labels: map[string]string{"safety": "true"}}) {
		t.Fatal("expected safety=true to be flagged as security/safety")
	}
	if !IsSecurityOrSafetySignal(AlertEvent{Title: "Unauthorized token intrusion detected"}) {
		t.Fatal("expected intrusion title to be flagged as security/safety")
	}
	if IsSecurityOrSafetySignal(AlertEvent{
		Title:  "Elevated p95 latency",
		Labels: map[string]string{"alertname": "HighLatency", "service_name": "checkout-api"},
	}) {
		t.Fatal("did not expect standard latency alert to be flagged as security/safety")
	}
}
