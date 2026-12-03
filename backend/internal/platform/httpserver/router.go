package httpserver

import (
	"encoding/json"
	"net/http"
)

// RouterOptions configures the versioned HTTP API router.
type RouterOptions struct {
	HealthHandler http.HandlerFunc
	ReadyHandler  http.HandlerFunc
}

// NewRouter constructs the IncidentIQ HTTP router with /api/v1 route prefixing.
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

	return mux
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
