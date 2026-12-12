package lab

import (
	"testing"
	"time"
)

func TestFaultControllerClampsResourceStressBoundsAndAutoExpires(t *testing.T) {
	disabled := NewFaultController(true, "production")
	if disabled.IsEnabled() {
		t.Fatalf("expected FaultController disabled in production environment")
	}
	if _, err := disabled.Set(FaultSpec{HTTP500Rate: 1}); err == nil {
		t.Fatalf("expected error setting faults when disabled")
	}

	fc := NewFaultController(true, "demo")
	defer fc.Clear()

	applied, err := fc.Set(FaultSpec{
		HTTP500Rate:    2.5,
		LatencyMs:      999999,
		CPUDurationSec: 500,
		MemoryMB:       4096,
		TTLSeconds:     9999,
	})
	if err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if applied.HTTP500Rate != 1.0 || applied.LatencyMs != MaxLatencyMs ||
		applied.CPUDurationSec != MaxCPUDurationSec || applied.MemoryMB != MaxMemoryMB {
		t.Fatalf("expected strict bounds clamping, got %+v", applied)
	}
	if time.Until(applied.ExpiresAt) > MaxFaultTTL+time.Second {
		t.Fatalf("expected TTL clamped to %s, got %s", MaxFaultTTL, time.Until(applied.ExpiresAt))
	}

	fc.Clear()
	if snap := fc.Snapshot(); snap.LatencyMs != 0 || snap.MemoryMB != 0 {
		t.Fatalf("expected cleared snapshot, got %+v", snap)
	}
}
