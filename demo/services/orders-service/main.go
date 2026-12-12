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

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/ordersvc"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rt, err := telemetry.Setup(ctx, telemetry.ConfigFromEnv("orders-service"))
	if err != nil {
		log.Fatalf("telemetry setup failed: %v", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Shutdown(shutdownCtx)
	}()
	rt.EmitDeploymentMarker(ctx)

	var store ordersvc.Store
	if dbURL := os.Getenv("ORDERS_DATABASE_URL"); dbURL != "" {
		pgStore, err := ordersvc.NewPostgresStore(ctx, dbURL, rt.Tracer)
		if err != nil {
			log.Fatalf("orders-service postgres init failed: %v", err)
		}
		store = pgStore
	} else {
		store = ordersvc.NewMemoryStore(rt.Tracer)
	}
	defer store.Close()

	addr := envOrDefault("ORDERS_SERVICE_ADDR", "127.0.0.1:8091")
	fc := lab.NewFaultController(os.Getenv("DEMO_LAB_ENABLED") == "true", envOrDefault("ENVIRONMENT", "demo"))
	srv := &http.Server{
		Addr:              addr,
		Handler:           ordersvc.NewServerWithLab(store, rt, fc),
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

	log.Printf("orders-service listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("orders-service failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
