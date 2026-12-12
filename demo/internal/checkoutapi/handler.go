package checkoutapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// CheckoutRequest represents a frontend checkout request.
type CheckoutRequest struct {
	ItemID   string `json:"item_id"`
	Quantity int    `json:"quantity"`
}

// Server implements the frontend-facing checkout-api HTTP handlers.
type Server struct {
	ordersBaseURL string
	httpClient    *http.Client
	rt            *telemetry.Runtime
}

// NewServer constructs an instrumented checkout-api HTTP handler.
func NewServer(ordersBaseURL string, httpClient *http.Client, rt *telemetry.Runtime) http.Handler {
	return NewServerWithLab(ordersBaseURL, httpClient, rt, nil)
}

// NewServerWithLab constructs an instrumented checkout-api handler with optional safety-gated Failure Lab middleware.
func NewServerWithLab(ordersBaseURL string, httpClient *http.Client, rt *telemetry.Runtime, fc *lab.FaultController) http.Handler {
	s := &Server{
		ordersBaseURL: strings.TrimRight(ordersBaseURL, "/"),
		httpClient:    httpClient,
		rt:            rt,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metadata", rt.MetadataHandler())
	mux.HandleFunc("GET /api/orders", s.handleListOrders)
	mux.HandleFunc("POST /api/checkout", s.handleCheckout)
	if fc != nil {
		fc.RegisterRoutes(mux)
	}

	var handler http.Handler = mux
	if fc != nil {
		handler = fc.Middleware(rt, handler)
	}
	return rt.WrapHandler("checkout-api", handler)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "checkout-api"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.ordersBaseURL+"/healthz", nil)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "service": "checkout-api"})
}

func (s *Server) handleListOrders(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.ordersBaseURL+"/orders", nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to create downstream request"})
		return
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "orders-service unavailable"})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read downstream response"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func (s *Server) handleCheckout(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.rt.Tracer.Start(r.Context(), "checkout.validate_cart")
	var reqBody CheckoutRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&reqBody); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "invalid request JSON")
		span.End()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(reqBody.ItemID) == "" || reqBody.Quantity < 1 || reqBody.Quantity > 100 {
		span.SetStatus(codes.Error, "invalid checkout parameters")
		span.End()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "item_id and quantity (1..100) are required"})
		return
	}
	span.SetAttributes(attribute.Int("demo.quantity", reqBody.Quantity))
	span.End()

	payload, _ := json.Marshal(reqBody)
	downstreamReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.ordersBaseURL+"/orders", bytes.NewReader(payload))
	if err != nil {
		s.rt.RecordOrderOutcome(ctx, "error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to build downstream order request"})
		return
	}
	downstreamReq.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient.Do(downstreamReq)
	if err != nil {
		s.rt.RecordOrderOutcome(ctx, "error")
		s.rt.Logger.ErrorContext(ctx, "downstream orders-service call failed", "error", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "orders-service request failed"})
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		s.rt.RecordOrderOutcome(ctx, "error")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read orders-service response"})
		return
	}

	if resp.StatusCode >= 400 {
		s.rt.RecordOrderOutcome(ctx, "error")
	} else {
		s.rt.RecordOrderOutcome(ctx, "success")
		s.rt.Logger.InfoContext(ctx, "checkout completed", "item_id", reqBody.ItemID, "quantity", reqBody.Quantity)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBytes)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
