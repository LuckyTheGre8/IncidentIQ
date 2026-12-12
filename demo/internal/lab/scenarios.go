package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func applyFault(ctx context.Context, client *http.Client, baseURL string, spec FaultSpec) error {
	body, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/_lab/faults", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("apply fault returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func clearFault(ctx context.Context, client *http.Client, baseURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, strings.TrimRight(baseURL, "/")+"/_lab/faults", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clear fault returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// HTTP500SpikeScenario deterministically triggers HTTP 500 responses on checkout-api and recovers.
func HTTP500SpikeScenario() ScenarioSpec {
	return ScenarioSpec{
		ID:                      "http_5xx_spike",
		Name:                    "Deterministic HTTP 500 Error Spike",
		Description:             "Injects 100% HTTP 500 responses on checkout-api /api/checkout while leaving orders-service healthy.",
		ExpectedDetectionRule:   "DemoHighHTTPErrorRate",
		ExpectedIncidentSummary: "Elevated 5xx error ratio on checkout-api with correlated error logs.",
		ExpectedEvidenceSources: []string{"prometheus", "loki", "tempo"},
		RecoveryProcedure:       "DELETE /_lab/faults on checkout-api and verify /api/checkout returns 201.",
		Trigger: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return applyFault(ctx, client, targets.CheckoutBaseURL, FaultSpec{
				HTTP500Rate: 1.0,
				TTLSeconds:  30,
			})
		},
		Recover: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return clearFault(ctx, client, targets.CheckoutBaseURL)
		},
	}
}

// ServiceCrashScenario simulates an orders-service crash/unavailability and verifies recovery.
func ServiceCrashScenario() ScenarioSpec {
	return ScenarioSpec{
		ID:                      "service_crash_unavailable",
		Name:                    "Downstream Service Crash / Unavailability",
		Description:             "Puts orders-service into simulated_crash=true causing checkout-api dependency failures and /readyz 503.",
		ExpectedDetectionRule:   "DemoServiceDown",
		ExpectedIncidentSummary: "orders-service unavailable; checkout-api returns 502 due to dependency failure.",
		ExpectedEvidenceSources: []string{"prometheus", "loki", "tempo"},
		RecoveryProcedure:       "DELETE /_lab/faults on orders-service and verify checkout-api /readyz returns 200.",
		Trigger: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return applyFault(ctx, client, targets.OrdersBaseURL, FaultSpec{
				SimulatedCrash: true,
				TTLSeconds:     30,
			})
		},
		Recover: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return clearFault(ctx, client, targets.OrdersBaseURL)
		},
	}
}

// HighLatencyScenario injects bounded request latency exceeding P95 alert thresholds.
func HighLatencyScenario(latencyMs int) ScenarioSpec {
	if latencyMs <= 0 || latencyMs > MaxLatencyMs {
		latencyMs = 250
	}
	return ScenarioSpec{
		ID:                      "high_latency_p99",
		Name:                    "Bounded Request Latency Spike",
		Description:             "Injects bounded latency into orders-service requests propagating upstream to checkout-api.",
		ExpectedDetectionRule:   "DemoHighHTTPLatencyP95",
		ExpectedIncidentSummary: "P95 request duration exceeds threshold across checkout-api -> orders-service traces.",
		ExpectedEvidenceSources: []string{"prometheus", "tempo"},
		RecoveryProcedure:       "DELETE /_lab/faults on orders-service.",
		Trigger: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return applyFault(ctx, client, targets.OrdersBaseURL, FaultSpec{
				LatencyMs:  latencyMs,
				TTLSeconds: 30,
			})
		},
		Recover: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return clearFault(ctx, client, targets.OrdersBaseURL)
		},
	}
}

// ResourceStressScenario triggers bounded CPU and memory allocation that expires automatically.
func ResourceStressScenario() ScenarioSpec {
	return ScenarioSpec{
		ID:                      "resource_cpu_memory_stress",
		Name:                    "Bounded CPU and Heap Memory Stress",
		Description:             "Allocates up to 16 MB heap and runs bounded cooperative CPU work for 2 seconds.",
		ExpectedDetectionRule:   "DemoHighHeapMemorySaturation",
		ExpectedIncidentSummary: "Transient heap/goroutine elevation in demo service without host exhaustion.",
		ExpectedEvidenceSources: []string{"prometheus", "loki"},
		RecoveryProcedure:       "DELETE /_lab/faults (or automatic TTL expiry releases allocation and calls runtime.GC).",
		Trigger: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return applyFault(ctx, client, targets.CheckoutBaseURL, FaultSpec{
				CPUDurationSec: 2,
				MemoryMB:       16,
				TTLSeconds:     15,
			})
		},
		Recover: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return clearFault(ctx, client, targets.CheckoutBaseURL)
		},
	}
}

// DatabaseDependencyFailureScenario injects orders-service DB failures causing readiness and checkout failures.
func DatabaseDependencyFailureScenario() ScenarioSpec {
	return ScenarioSpec{
		ID:                      "database_dependency_failure",
		Name:                    "Database Dependency Outage and Recovery",
		Description:             "Simulates database unavailability inside orders-service causing /readyz 503 and upstream checkout 502 errors.",
		ExpectedDetectionRule:   "DemoHighHTTPErrorRate",
		ExpectedIncidentSummary: "orders-service database ping/write errors cascade into checkout-api failures.",
		ExpectedEvidenceSources: []string{"prometheus", "loki", "tempo"},
		RecoveryProcedure:       "DELETE /_lab/faults on orders-service and verify /readyz on both orders-service and checkout-api returns 200.",
		Trigger: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return applyFault(ctx, client, targets.OrdersBaseURL, FaultSpec{
				DBFailureMode: "unavailable",
				TTLSeconds:    30,
			})
		},
		Recover: func(ctx context.Context, targets DemoTargets, client *http.Client) error {
			return clearFault(ctx, client, targets.OrdersBaseURL)
		},
	}
}
