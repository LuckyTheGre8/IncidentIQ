package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
)

func main() {
	scenarioID := flag.String("scenario", "http_5xx_spike", "Failure scenario ID to execute")
	checkoutURL := flag.String("checkout", "http://127.0.0.1:8090", "Isolated demo checkout-api URL")
	ordersURL := flag.String("orders", "http://127.0.0.1:8091", "Isolated demo orders-service URL")
	env := flag.String("env", "demo", "Target environment (must be demo or test)")
	requests := flag.Int("requests", 10, "Requests per baseline/fault/recovery burst")
	listOnly := flag.Bool("list", false, "List available failure scenarios and exit")
	flag.Parse()

	specs := []lab.ScenarioSpec{
		lab.HTTP500SpikeScenario(),
		lab.ServiceCrashScenario(),
		lab.HighLatencyScenario(250),
		lab.ResourceStressScenario(),
		lab.DatabaseDependencyFailureScenario(),
	}

	if *listOnly {
		for _, s := range specs {
			fmt.Printf("%-28s rule=%-26s %s\n", s.ID, s.ExpectedDetectionRule, s.Description)
		}
		return
	}

	runner, err := lab.NewScenarioRunner(lab.DemoTargets{
		Environment:      *env,
		CheckoutBaseURL:  *checkoutURL,
		OrdersBaseURL:    *ordersURL,
		RequestsPerBurst: *requests,
	}, nil, specs...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scenario runner error: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	res, err := runner.Run(ctx, *scenarioID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scenario %q failed: %v\n", *scenarioID, err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
}
