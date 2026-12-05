package database_test

import (
	"context"
	"testing"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
)

func TestOpenPoolValidation(t *testing.T) {
	if _, err := database.OpenPool(context.Background(), "", database.DefaultPoolOptions()); err == nil {
		t.Fatal("expected error for empty database URL")
	}
	if _, err := database.OpenPool(context.Background(), "://not-a-valid-dsn", database.DefaultPoolOptions()); err == nil {
		t.Fatal("expected error for invalid database URL")
	}
}

func TestHealthCheckNilPool(t *testing.T) {
	chk := database.HealthCheck(nil)
	if err := chk(context.Background()); err == nil {
		t.Fatal("expected error when pool is nil")
	}
}
