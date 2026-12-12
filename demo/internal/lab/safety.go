package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	MaxRequestsPerSecond = 50
	MaxTotalRequests     = 500
	MaxRequestTimeout    = 5 * time.Second
)

var (
	// ErrUnsafeTarget indicates an attempted Failure Simulation Lab action against a non-demo or disallowed target.
	ErrUnsafeTarget = errors.New("unsafe target: failure simulation lab only permits isolated demo targets")
)

var allowedDemoHosts = map[string]bool{
	"127.0.0.1":      true,
	"localhost":      true,
	"::1":            true,
	"checkout-api":   true,
	"orders-service": true,
}

// ValidateDemoTarget enforces that environment is "demo" or "test" and targetURL points strictly
// to an isolated demo hostname or loopback address (never production/external hosts).
func ValidateDemoTarget(rawURL, env string) error {
	cleanEnv := strings.ToLower(strings.TrimSpace(env))
	if cleanEnv != "demo" && cleanEnv != "test" {
		return fmt.Errorf("%w: environment %q is not demo/test", ErrUnsafeTarget, env)
	}

	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid URL: %v", ErrUnsafeTarget, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrUnsafeTarget, parsed.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: empty hostname", ErrUnsafeTarget)
	}
	if allowedDemoHosts[host] || strings.HasPrefix(host, "demo-") {
		return nil
	}
	return fmt.Errorf("%w: host %q is outside the isolated demo allowlist", ErrUnsafeTarget, host)
}

// LoadConfig bounds traffic generation against checkout-api.
type LoadConfig struct {
	TargetBaseURL     string
	Environment       string
	Requests          int
	RequestsPerSecond int
	Timeout           time.Duration
}

// LoadReport summarizes deterministic HTTP load results.
type LoadReport struct {
	TotalSent       int     `json:"total_sent"`
	Succeeded       int     `json:"succeeded"`
	ClientErrors    int     `json:"client_errors"`
	ServerErrors    int     `json:"server_errors"`
	TransportErrors int     `json:"transport_errors"`
	P95LatencyMs    float64 `json:"p95_latency_ms"`
}

// RunTraffic executes a bounded, safety-validated synthetic traffic burst against POST /api/checkout.
func RunTraffic(ctx context.Context, cfg LoadConfig, client *http.Client) (LoadReport, error) {
	if err := ValidateDemoTarget(cfg.TargetBaseURL, cfg.Environment); err != nil {
		return LoadReport{}, err
	}
	if cfg.Requests <= 0 {
		cfg.Requests = 10
	}
	if cfg.Requests > MaxTotalRequests {
		return LoadReport{}, fmt.Errorf("%w: requests %d exceeds max %d", ErrUnsafeTarget, cfg.Requests, MaxTotalRequests)
	}
	if cfg.RequestsPerSecond <= 0 {
		cfg.RequestsPerSecond = 10
	}
	if cfg.RequestsPerSecond > MaxRequestsPerSecond {
		cfg.RequestsPerSecond = MaxRequestsPerSecond
	}
	if cfg.Timeout <= 0 || cfg.Timeout > MaxRequestTimeout {
		cfg.Timeout = MaxRequestTimeout
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}

	endpoint := strings.TrimRight(cfg.TargetBaseURL, "/") + "/api/checkout"
	payload, _ := json.Marshal(map[string]any{"item_id": "sku-keyboard", "quantity": 1})

	interval := time.Second / time.Duration(cfg.RequestsPerSecond)
	latencies := make([]float64, 0, cfg.Requests)
	var rep LoadReport

	for i := 0; i < cfg.Requests; i++ {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			cancel()
			rep.TransportErrors++
			rep.TotalSent++
			continue
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
		latencies = append(latencies, elapsedMs)
		cancel()

		rep.TotalSent++
		if err != nil {
			rep.TransportErrors++
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				rep.Succeeded++
			case resp.StatusCode >= 400 && resp.StatusCode < 500:
				rep.ClientErrors++
			default:
				rep.ServerErrors++
			}
		}

		if i < cfg.Requests-1 && interval > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	if len(latencies) > 0 {
		sort.Float64s(latencies)
		idx := int(float64(len(latencies)-1) * 0.95)
		rep.P95LatencyMs = latencies[idx]
	}
	return rep, nil
}
