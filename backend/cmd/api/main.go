package main

import (
	"log/slog"
	"net/http"
	"os"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		bootstrapLog := logging.New("error", "", os.Stderr)
		bootstrapLog.Error("invalid configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := logging.New(cfg.LogLevel, cfg.Env, os.Stdout)
	logger.Info("starting incidentiq-api", slog.Any("config", cfg))

	router := httpserver.NewRouter(httpserver.RouterOptions{})
	handler := httpserver.Chain(
		router,
		httpserver.RequestID,
		httpserver.SecurityHeaders,
		httpserver.Recover(logger),
		httpserver.AccessLog(logger),
		httpserver.MaxBodyBytes(cfg.MaxBodyBytes),
	)

	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
