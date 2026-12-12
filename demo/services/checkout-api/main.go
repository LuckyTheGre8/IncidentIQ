package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/checkoutapi"
	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := telemetry.Setup(ctx, telemetry.ConfigFromEnv("checkout-api"))
	if err != nil {
		log.Fatalf("telemetry setup failed: %v", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Shutdown(shutdownCtx)
	}()
	rt.EmitDeploymentMarker(ctx)

	ordersURL := envOrDefault("ORDERS_SERVICE_URL", "http://127.0.0.1:8091")
	addr := envOrDefault("CHECKOUT_API_ADDR", "127.0.0.1:8090")
	fc := lab.NewFaultController(os.Getenv("DEMO_LAB_ENABLED") == "true", envOrDefault("ENVIRONMENT", "demo"))

	handler := checkoutapi.NewServerWithLab(ordersURL, rt.NewHTTPClient(5*time.Second), rt, fc)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("checkout-api listening on %s (orders=%s)", addr, ordersURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("checkout-api failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
