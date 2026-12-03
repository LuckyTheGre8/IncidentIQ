package httpserver_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func TestServerGracefulShutdownCompletesInFlightRequests(t *testing.T) {
	cfg, err := config.LoadFromEnv(func(key string) string {
		switch key {
		case "INCIDENTIQ_ENV":
			return "test"
		case "API_SHUTDOWN_TIMEOUT":
			return "5s"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	logger := logging.New("info", "test", io.Discard)
	healthReg := health.NewRegistry(logger)

	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", healthReg.LivenessHandler())
	mux.HandleFunc("GET /api/v1/ready", healthReg.ReadinessHandler())
	mux.HandleFunc("GET /api/v1/slow", func(w http.ResponseWriter, _ *http.Request) {
		close(inFlightStarted)
		<-releaseInFlight
		httpserver.WriteJSON(w, http.StatusOK, map[string]string{"done": "yes"})
	})

	handler := httpserver.Chain(
		mux,
		httpserver.RequestID,
		httpserver.SecurityHeaders,
		httpserver.Recover(logger),
		httpserver.AccessLog(logger),
	)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := httpserver.NewServer(cfg, handler, healthReg, logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.ServeListener(ctx, ln, readyCh)
	}()

	addr := <-readyCh
	baseURL := "http://" + addr

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}

	resp, err := client.Get(baseURL + "/api/v1/ready")
	if err != nil {
		t.Fatalf("GET /api/v1/ready failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ready before shutdown, got %d", resp.StatusCode)
	}

	slowResultCh := make(chan int, 1)
	slowErrCh := make(chan error, 1)
	go func() {
		r, err := client.Get(baseURL + "/api/v1/slow")
		if err != nil {
			slowErrCh <- err
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		slowResultCh <- r.StatusCode
	}()

	<-inFlightStarted

	// Trigger graceful shutdown while /api/v1/slow is still in flight.
	cancel()

	// Wait briefly for shutdown handler to flip draining flag.
	deadline := time.Now().Add(2 * time.Second)
	for !healthReg.IsDraining() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !healthReg.IsDraining() {
		t.Fatalf("expected health registry to enter draining state during shutdown")
	}

	// Release in-flight request; graceful shutdown must let it succeed before stopping.
	close(releaseInFlight)

	select {
	case err := <-slowErrCh:
		t.Fatalf("in-flight request failed during graceful shutdown: %v", err)
	case status := <-slowResultCh:
		if status != http.StatusOK {
			t.Fatalf("expected in-flight request status 200, got %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for in-flight request")
	}

	select {
	case err := <-serveErrCh:
		if err != nil {
			t.Fatalf("expected clean server shutdown, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server shutdown")
	}
}
