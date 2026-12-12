package tests

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/checkoutapi"
	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/ordersvc"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestDemoSafetyRailsBlockProductionAndExternalTargets(t *testing.T) {
	if err := lab.ValidateDemoTarget("https://prod.example.com", "demo"); err == nil {
		t.Fatalf("expected external hostname rejected")
	}
	if err := lab.ValidateDemoTarget("http://127.0.0.1:8090", "production"); err == nil {
		t.Fatalf("expected production environment rejected")
	}
	if err := lab.ValidateDemoTarget("http://checkout-api:8090", "demo"); err != nil {
		t.Fatalf("expected isolated demo host allowed, got %v", err)
	}

	disabledFC := lab.NewFaultController(false, "demo")
	mux := http.NewServeMux()
	disabledFC.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/_lab/faults")
	if err != nil {
		t.Fatalf("GET /_lab/faults: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when DEMO_LAB_ENABLED=false, got %d", resp.StatusCode)
	}
}

func TestFailureSimulationScenariosAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ordersRT, err := telemetry.Setup(ctx, telemetry.Config{
		ServiceName:       "orders-service",
		ServiceNamespace:  "incidentiq-demo",
		ServiceVersion:    "0.1.0",
		Environment:       "test",
		LogWriter:         io.Discard,
		ExtraSpanProc:     tracetest.NewSpanRecorder(),
		ExtraMetricReader: sdkmetric.NewManualReader(),
	})
	if err != nil {
		t.Fatalf("orders telemetry setup: %v", err)
	}
	defer func() { _ = ordersRT.Shutdown(context.Background()) }()

	checkoutRT, err := telemetry.Setup(ctx, telemetry.Config{
		ServiceName:       "checkout-api",
		ServiceNamespace:  "incidentiq-demo",
		ServiceVersion:    "0.1.0",
		Environment:       "test",
		LogWriter:         io.Discard,
		ExtraSpanProc:     tracetest.NewSpanRecorder(),
		ExtraMetricReader: sdkmetric.NewManualReader(),
	})
	if err != nil {
		t.Fatalf("checkout telemetry setup: %v", err)
	}
	defer func() { _ = checkoutRT.Shutdown(context.Background()) }()

	ordersFC := lab.NewFaultController(true, "test")
	checkoutFC := lab.NewFaultController(true, "test")

	ordersSrv := httptest.NewServer(ordersvc.NewServerWithLab(ordersvc.NewMemoryStore(ordersRT.Tracer), ordersRT, ordersFC))
	defer ordersSrv.Close()

	checkoutSrv := httptest.NewServer(checkoutapi.NewServerWithLab(ordersSrv.URL, checkoutRT.NewHTTPClient(3*time.Second), checkoutRT, checkoutFC))
	defer checkoutSrv.Close()

	runner, err := lab.NewScenarioRunner(
		lab.DemoTargets{
			Environment:      "test",
			CheckoutBaseURL:  checkoutSrv.URL,
			OrdersBaseURL:    ordersSrv.URL,
			RequestsPerBurst: 4,
		},
		checkoutSrv.Client(),
		lab.HTTP500SpikeScenario(),
		lab.ServiceCrashScenario(),
		lab.HighLatencyScenario(40),
		lab.ResourceStressScenario(),
		lab.DatabaseDependencyFailureScenario(),
	)
	if err != nil {
		t.Fatalf("NewScenarioRunner: %v", err)
	}

	// 1. HTTP 500 error spike
	resHTTP, err := runner.Run(ctx, "http_5xx_spike")
	if err != nil {
		t.Fatalf("http_5xx_spike failed: %v", err)
	}
	if resHTTP.FaultTraffic.ServerErrors != 4 || !resHTTP.RecoveryVerified {
		t.Fatalf("expected 4 server errors during fault and clean recovery, got %+v", resHTTP)
	}

	// 2. Service crash unavailable
	resCrash, err := runner.Run(ctx, "service_crash_unavailable")
	if err != nil {
		t.Fatalf("service_crash_unavailable failed: %v", err)
	}
	if resCrash.FaultTraffic.ServerErrors != 4 || !resCrash.RecoveryVerified {
		t.Fatalf("expected upstream 502 server errors during crash and clean recovery, got %+v", resCrash)
	}

	// 3. Bounded latency spike
	resLatency, err := runner.Run(ctx, "high_latency_p99")
	if err != nil {
		t.Fatalf("high_latency_p99 failed: %v", err)
	}
	if resLatency.FaultTraffic.P95LatencyMs < 35 || !resLatency.RecoveryVerified {
		t.Fatalf("expected elevated latency >= 35ms and recovery, got %+v", resLatency)
	}

	// 4. Bounded CPU and memory stress
	resStress, err := runner.Run(ctx, "resource_cpu_memory_stress")
	if err != nil {
		t.Fatalf("resource_cpu_memory_stress failed: %v", err)
	}
	if !resStress.RecoveryVerified {
		t.Fatalf("expected clean recovery after bounded stress, got %+v", resStress)
	}

	// 5. Database dependency failure and recovery
	resDB, err := runner.Run(ctx, "database_dependency_failure")
	if err != nil {
		t.Fatalf("database_dependency_failure failed: %v", err)
	}
	if resDB.FaultTraffic.ServerErrors != 4 || !resDB.RecoveryVerified {
		t.Fatalf("expected 4 server errors during DB failure and clean recovery, got %+v", resDB)
	}
}
