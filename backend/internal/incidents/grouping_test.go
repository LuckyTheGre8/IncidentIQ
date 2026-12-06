package incidents_test

import (
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/google/uuid"
)

func TestDeriveGroupKeyStrategies(t *testing.T) {
	svcID := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	sig := incidents.AlertSignal{
		ServiceID:   &svcID,
		Fingerprint: "fp-abc-123",
		Labels: map[string]string{
			"alertname":    "DemoHighHTTPErrorRate",
			"service_name": "checkout-api",
		},
	}

	k, rule := incidents.DeriveGroupKey(incidents.DefaultGroupingConfig(), sig)
	if k != "fp:fp-abc-123" || rule != string(incidents.GroupByFingerprint) {
		t.Fatalf("unexpected fingerprint grouping key=%q rule=%q", k, rule)
	}

	cfgSvcAlert := incidents.GroupingConfig{Strategy: incidents.GroupByServiceAlertName}
	k, rule = incidents.DeriveGroupKey(cfgSvcAlert, sig)
	if k != "svc_alert:"+svcID.String()+":demohighttperrorrate" && k != "svc_alert:"+svcID.String()+":demohighhttperrorrate" {
		t.Fatalf("unexpected service_alertname key=%q rule=%q", k, rule)
	}
	if rule != string(incidents.GroupByServiceAlertName) {
		t.Fatalf("unexpected rule %q", rule)
	}

	// Falls back cleanly to fingerprint when service labels/ID are missing.
	noSvcSig := incidents.AlertSignal{Fingerprint: "fp-fallback-1", Labels: map[string]string{}}
	k, rule = incidents.DeriveGroupKey(incidents.GroupingConfig{Strategy: incidents.GroupByService}, noSvcSig)
	if k != "fp:fp-fallback-1" || rule != string(incidents.GroupByFingerprint) {
		t.Fatalf("expected fingerprint fallback without service labels, got key=%q rule=%q", k, rule)
	}

	def := incidents.DefaultGroupingConfig()
	if def.DeduplicationWindow != 30*time.Minute || def.ReopenWindow != 15*time.Minute {
		t.Fatalf("unexpected default grouping config: %+v", def)
	}
}
