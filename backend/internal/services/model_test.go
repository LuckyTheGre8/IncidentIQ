package services_test

import (
	"testing"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func TestServiceDomainValidators(t *testing.T) {
	for _, env := range []string{"production", "staging", "development", "demo", "DEMO"} {
		if !services.IsValidEnvironment(env) {
			t.Fatalf("expected valid environment %q", env)
		}
	}
	for _, bad := range []string{"", "qa", "sandbox"} {
		if services.IsValidEnvironment(bad) {
			t.Fatalf("expected invalid environment %q", bad)
		}
	}

	for _, tier := range []string{"critical", "high", "standard", "low"} {
		if !services.IsValidTier(tier) {
			t.Fatalf("expected valid tier %q", tier)
		}
	}
	if services.IsValidTier("platinum") {
		t.Fatal("expected invalid tier platinum")
	}

	if !services.IsValidProvenance(services.ProvenanceDeclared) || !services.IsValidProvenance(services.ProvenanceObserved) {
		t.Fatal("expected declared and observed provenances to be valid")
	}
	if services.IsValidProvenance("inferred") {
		t.Fatal("expected inferred provenance to be rejected")
	}
}
