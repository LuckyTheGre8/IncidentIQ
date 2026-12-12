package ordersvc

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
	"github.com/LuckyTheGre8/IncidentIQ/demo/pkg/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// CreateOrderRequest defines the POST /orders payload.
type CreateOrderRequest struct {
	ItemID   string `json:"item_id"`
	Quantity int    `json:"quantity"`
}

// Server implements the dependent orders-service HTTP endpoints.
type Server struct {
	store Store
	rt    *telemetry.Runtime
}

// NewServer constructs an instrumented orders-service HTTP handler.
func NewServer(store Store, rt *telemetry.Runtime) http.Handler {
	return NewServerWithLab(store, rt, nil)
}

// NewServerWithLab constructs an instrumented orders-service handler with optional safety-gated Failure Lab middleware.
func NewServerWithLab(store Store, rt *telemetry.Runtime, fc *lab.FaultController) http.Handler {
	s := &Server{store: NewFaultInjectedStore(store, fc), rt: rt}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metadata", rt.MetadataHandler())
	mux.HandleFunc("GET /orders", s.handleListOrders)
	mux.HandleFunc("POST /orders", s.handleCreateOrder)
	if fc != nil {
		fc.RegisterRoutes(mux)
	}

	var handler http.Handler = mux
	if fc != nil {
		handler = fc.Middleware(rt, handler)
	}
	return rt.WrapHandler("orders-service", handler)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "orders-service"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "service": "orders-service"})
}

func (s *Server) handleListOrders(w http.ResponseWriter, r *http.Request) {
	orders, err := s.store.ListOrders(r.Context(), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list orders"})
		return
	}
	if orders == nil {
		orders = []Order{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orders})
}

func (s *Server) handleCreateOrder(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.rt.Tracer.Start(r.Context(), "orders.process_order")
	defer span.End()

	var req CreateOrderRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "invalid JSON")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.ItemID = strings.TrimSpace(req.ItemID)
	if req.ItemID == "" || req.Quantity < 1 || req.Quantity > 100 {
		span.SetStatus(codes.Error, "invalid order fields")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "item_id and quantity (1..100) are required"})
		return
	}

	span.SetAttributes(attribute.Int("demo.quantity", req.Quantity))
	order, err := s.store.CreateOrder(ctx, req.ItemID, req.Quantity)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		s.rt.RecordOrderOutcome(ctx, "error")
		s.rt.Logger.WarnContext(ctx, "order creation rejected", "item_id", req.ItemID, "reason", err.Error())
		if errors.Is(err, ErrUnknownItem) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown item_id"})
			return
		}
		if errors.Is(err, ErrInsufficientStock) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "insufficient inventory"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create order"})
		return
	}

	s.rt.RecordOrderOutcome(ctx, "success")
	s.rt.Logger.InfoContext(ctx, "order confirmed", "order_id", order.ID, "item_id", order.ItemID, "quantity", order.Quantity)
	writeJSON(w, http.StatusCreated, order)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
