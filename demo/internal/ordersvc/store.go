package ordersvc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

var (
	ErrUnknownItem       = errors.New("unknown item_id")
	ErrInsufficientStock = errors.New("insufficient inventory")
)

// Order represents a processed demo order.
type Order struct {
	ID        string    `json:"id"`
	ItemID    string    `json:"item_id"`
	Quantity  int       `json:"quantity"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Store abstracts order persistence for deterministic tests and PostgreSQL deployments.
type Store interface {
	CreateOrder(ctx context.Context, itemID string, quantity int) (Order, error)
	ListOrders(ctx context.Context, limit int) ([]Order, error)
	Ping(ctx context.Context) error
	Close()
}

// MemoryStore is a thread-safe deterministic in-memory order and inventory store.
type MemoryStore struct {
	tracer trace.Tracer
	mu     sync.RWMutex
	stock  map[string]int
	orders []Order
}

// NewMemoryStore creates an initialized MemoryStore with deterministic catalog inventory.
func NewMemoryStore(tracer trace.Tracer) *MemoryStore {
	return &MemoryStore{
		tracer: tracer,
		stock: map[string]int{
			"sku-widget":  100000,
			"sku-sensor":  100000,
			"sku-gateway": 100000,
		},
	}
}

func (m *MemoryStore) CreateOrder(ctx context.Context, itemID string, quantity int) (Order, error) {
	_, span := m.tracer.Start(ctx, "orders.store.create",
		trace.WithAttributes(attribute.String("db.system.name", "memory")),
	)
	defer span.End()

	m.mu.Lock()
	defer m.mu.Unlock()

	avail, ok := m.stock[itemID]
	if !ok {
		span.SetStatus(codes.Error, "unknown item")
		return Order{}, ErrUnknownItem
	}
	if avail < quantity {
		span.SetStatus(codes.Error, "insufficient stock")
		return Order{}, ErrInsufficientStock
	}
	m.stock[itemID] = avail - quantity

	order := Order{
		ID:        uuid.NewString(),
		ItemID:    itemID,
		Quantity:  quantity,
		Status:    "confirmed",
		CreatedAt: time.Now().UTC(),
	}
	m.orders = append(m.orders, order)
	if len(m.orders) > 500 {
		m.orders = m.orders[len(m.orders)-500:]
	}
	return order, nil
}

func (m *MemoryStore) ListOrders(ctx context.Context, limit int) ([]Order, error) {
	_, span := m.tracer.Start(ctx, "orders.store.list",
		trace.WithAttributes(attribute.String("db.system.name", "memory")),
	)
	defer span.End()

	if limit <= 0 || limit > 100 {
		limit = 50
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	total := len(m.orders)
	start := 0
	if total > limit {
		start = total - limit
	}
	out := make([]Order, 0, total-start)
	for i := total - 1; i >= start; i-- {
		out = append(out, m.orders[i])
	}
	return out, nil
}

func (m *MemoryStore) Ping(_ context.Context) error { return nil }
func (m *MemoryStore) Close()                       {}

// PostgresStore backs orders-service with a real PostgreSQL table when ORDERS_DATABASE_URL is configured.
type PostgresStore struct {
	pool   *pgxpool.Pool
	tracer trace.Tracer
}

// NewPostgresStore connects to databaseURL and ensures the demo orders table exists.
func NewPostgresStore(ctx context.Context, databaseURL string, tracer trace.Tracer) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect demo postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping demo postgres: %w", err)
	}
	if _, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS demo_orders (
			id UUID PRIMARY KEY,
			item_id TEXT NOT NULL,
			quantity INT NOT NULL CHECK (quantity > 0),
			status TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ensure demo_orders table: %w", err)
	}
	return &PostgresStore{pool: pool, tracer: tracer}, nil
}

func (p *PostgresStore) CreateOrder(ctx context.Context, itemID string, quantity int) (Order, error) {
	ctx, span := p.tracer.Start(ctx, "orders.db.insert",
		trace.WithAttributes(attribute.String("db.system.name", "postgresql")),
	)
	defer span.End()

	id := uuid.New()
	var o Order
	err := p.pool.QueryRow(ctx, `
		INSERT INTO demo_orders (id, item_id, quantity, status)
		VALUES ($1, $2, $3, 'confirmed')
		RETURNING id::text, item_id, quantity, status, created_at
	`, id, itemID, quantity).Scan(&o.ID, &o.ItemID, &o.Quantity, &o.Status, &o.CreatedAt)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "postgres insert failed")
		return Order{}, err
	}
	return o, nil
}

func (p *PostgresStore) ListOrders(ctx context.Context, limit int) ([]Order, error) {
	ctx, span := p.tracer.Start(ctx, "orders.db.list",
		trace.WithAttributes(attribute.String("db.system.name", "postgresql")),
	)
	defer span.End()

	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, `
		SELECT id::text, item_id, quantity, status, created_at
		FROM demo_orders
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "postgres select failed")
		return nil, err
	}
	defer rows.Close()

	var out []Order
	for rows.Next() {
		var o Order
		if err := rows.Scan(&o.ID, &o.ItemID, &o.Quantity, &o.Status, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (p *PostgresStore) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }
func (p *PostgresStore) Close()                         { p.pool.Close() }
