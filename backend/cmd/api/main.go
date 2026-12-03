package main

import (
	"log"
	"net/http"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}

	router := httpserver.NewRouter(httpserver.RouterOptions{})

	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           router,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	log.Printf("incidentiq-api listening on %s (env=%s)", srv.Addr, cfg.Env)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}
