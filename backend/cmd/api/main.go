package main

import (
	"log"
	"net/http"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
)

func main() {
	router := httpserver.NewRouter(httpserver.RouterOptions{})

	srv := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("incidentiq-api listening on %s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server failed: %v", err)
	}
}
