package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
)

// Server wraps http.Server with explicit timeouts, readiness drain, and graceful shutdown.
type Server struct {
	httpServer      *http.Server
	health          *health.Registry
	logger          *slog.Logger
	shutdownTimeout time.Duration

	mu       sync.RWMutex
	boundAdd string
}

// NewServer builds a configured HTTP Server using validated timeouts from cfg.
func NewServer(cfg config.Config, handler http.Handler, healthReg *health.Registry, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		httpServer: &http.Server{
			Addr:              cfg.Addr(),
			Handler:           handler,
			ReadHeaderTimeout: cfg.ReadHeaderTimeout,
			ReadTimeout:       cfg.ReadTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			IdleTimeout:       cfg.IdleTimeout,
			MaxHeaderBytes:    1 << 20, // 1 MiB
		},
		health:          healthReg,
		logger:          logger,
		shutdownTimeout: cfg.ShutdownTimeout,
	}
}

// Addr returns the bound listener address once Run has started listening.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.boundAdd != "" {
		return s.boundAdd
	}
	return s.httpServer.Addr
}

// Run starts listening on the configured address and blocks until ctx is canceled
// or the server exits. If readyCh is non-nil, the bound address is sent to it once listening.
func (s *Server) Run(ctx context.Context, readyCh chan<- string) error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.httpServer.Addr, err)
	}

	s.mu.Lock()
	s.boundAdd = ln.Addr().String()
	s.mu.Unlock()

	if readyCh != nil {
		select {
		case readyCh <- s.boundAdd:
		default:
		}
	}

	s.logger.Info("http server listening", slog.String("addr", s.boundAdd))

	serveErrCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	select {
	case err := <-serveErrCh:
		return err
	case <-ctx.Done():
		if s.health != nil {
			s.health.SetDraining(true)
		}
		s.logger.Info("initiating graceful shutdown", slog.Duration("shutdown_timeout", s.shutdownTimeout))

		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		defer cancel()

		shutdownErr := s.httpServer.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			_ = s.httpServer.Close()
			<-serveErrCh
			return fmt.Errorf("graceful shutdown: %w", shutdownErr)
		}

		if err := <-serveErrCh; err != nil {
			return err
		}
		s.logger.Info("http server stopped cleanly")
		return nil
	}
}
