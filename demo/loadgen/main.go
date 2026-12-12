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
	targetURL := flag.String("target", "http://127.0.0.1:8081", "Isolated demo checkout-api URL")
	env := flag.String("env", "demo", "Target environment (must be demo or test)")
	requests := flag.Int("requests", 20, "Total bounded checkout requests (max 500)")
	rps := flag.Int("rps", 10, "Requests per second (max 50)")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	report, err := lab.RunTraffic(ctx, lab.LoadConfig{
		TargetBaseURL:     *targetURL,
		Environment:       *env,
		Requests:          *requests,
		RequestsPerSecond: *rps,
		Timeout:           lab.MaxRequestTimeout,
	}, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loadgen error: %v\n", err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}
