package httpserver

import (
	"encoding/json"
	"net/http"
)

// RouterOptions configures the versioned HTTP API router.
type RouterOptions struct {
	HealthHandler  http.HandlerFunc
	ReadyHandler   http.HandlerFunc
	RegisterRoutes func(mux *http.ServeMux)
}

// NewRouter constructs the IncidentIQ HTTP router with /api/v1 route prefixing
// and consistent JSON error envelopes for unmatched routes and methods.
func NewRouter(opts RouterOptions) http.Handler {
	mux := http.NewServeMux()

	healthHandler := opts.HealthHandler
	if healthHandler == nil {
		healthHandler = defaultStatusHandler("alive")
	}

	readyHandler := opts.ReadyHandler
	if readyHandler == nil {
		readyHandler = defaultStatusHandler("ready")
	}

	mux.HandleFunc("GET /api/v1/health", healthHandler)
	mux.HandleFunc("GET /api/v1/ready", readyHandler)

	if opts.RegisterRoutes != nil {
		opts.RegisterRoutes(mux)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := mux.Handler(r)
		if pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}

		// Capture ServeMux's 404/405 decision (including Allow header) and emit JSON.
		probe := &statusProbeWriter{header: make(http.Header)}
		h.ServeHTTP(probe, r)

		if probe.status == http.StatusMethodNotAllowed {
			if allow := probe.header.Get("Allow"); allow != "" {
				w.Header().Set("Allow", allow)
			}
			WriteError(w, r, http.StatusMethodNotAllowed, CodeMethodNotAllowed, "method not allowed")
			return
		}

		WriteError(w, r, http.StatusNotFound, CodeNotFound, "route not found")
	})
}

func defaultStatusHandler(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{
			"status": status,
		})
	}
}

// WriteJSON encodes payload as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type statusProbeWriter struct {
	header http.Header
	status int
}

func (p *statusProbeWriter) Header() http.Header {
	return p.header
}

func (p *statusProbeWriter) WriteHeader(statusCode int) {
	if p.status == 0 {
		p.status = statusCode
	}
}

func (p *statusProbeWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return len(b), nil
}
