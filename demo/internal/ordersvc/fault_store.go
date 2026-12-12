package ordersvc

import (
	"context"
	"fmt"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/demo/internal/lab"
)

// FaultInjectedStore wraps a Store with safety-gated database dependency failure injection.
type FaultInjectedStore struct {
	inner Store
	fc    *lab.FaultController
}

// NewFaultInjectedStore returns a Store wrapper that simulates DB outages only when fc has DBFailure active.
func NewFaultInjectedStore(inner Store, fc *lab.FaultController) Store {
	if fc == nil || !fc.IsEnabled() {
		return inner
	}
	return &FaultInjectedStore{inner: inner, fc: fc}
}

func (f *FaultInjectedStore) checkFailure(ctx context.Context) error {
	mode := f.fc.DBFailure()
	switch mode {
	case "":
		return nil
	case "timeout":
		select {
		case <-ctx.Done():
			return fmt.Errorf("simulated database timeout: %w", ctx.Err())
		case <-time.After(150 * time.Millisecond):
			return fmt.Errorf("simulated database dependency timeout exceeded")
		}
	default:
		return fmt.Errorf("simulated database dependency failure (%s)", mode)
	}
}

func (f *FaultInjectedStore) CreateOrder(ctx context.Context, itemID string, quantity int) (Order, error) {
	if err := f.checkFailure(ctx); err != nil {
		return Order{}, err
	}
	return f.inner.CreateOrder(ctx, itemID, quantity)
}

func (f *FaultInjectedStore) ListOrders(ctx context.Context, limit int) ([]Order, error) {
	if err := f.checkFailure(ctx); err != nil {
		return nil, err
	}
	return f.inner.ListOrders(ctx, limit)
}

func (f *FaultInjectedStore) Ping(ctx context.Context) error {
	if err := f.checkFailure(ctx); err != nil {
		return err
	}
	return f.inner.Ping(ctx)
}

func (f *FaultInjectedStore) Close() {
	f.inner.Close()
}
