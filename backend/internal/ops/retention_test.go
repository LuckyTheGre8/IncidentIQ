package ops

import "testing"

func TestNormalizeRetentionPolicyBounds(t *testing.T) {
	def, err := NormalizeRetentionPolicy(RetentionPolicy{})
	if err != nil {
		t.Fatalf("expected empty policy to adopt defaults cleanly: %v", err)
	}
	if def.OutboxRetentionDays != 30 || def.CompletedJobsRetentionDays != 14 ||
		def.DeliveriesRetentionDays != 30 || def.AlertEventsRetentionDays != 90 || def.BatchLimit != 1000 {
		t.Fatalf("unexpected default retention policy: %+v", def)
	}

	if _, err := NormalizeRetentionPolicy(RetentionPolicy{AlertEventsRetentionDays: 3}); err == nil {
		t.Fatal("expected alert_events retention < 7 days to fail validation")
	}
	if _, err := NormalizeRetentionPolicy(RetentionPolicy{OutboxRetentionDays: -1}); err == nil {
		t.Fatal("expected negative outbox retention to fail validation")
	}
	if _, err := NormalizeRetentionPolicy(RetentionPolicy{BatchLimit: 10000}); err == nil {
		t.Fatal("expected oversized batch_limit to fail validation")
	}
}
