package notifications

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

var (
	// ErrPermanent indicates a non-retryable delivery failure (e.g., invalid destination or HTTP 400).
	ErrPermanent = errors.New("permanent notification failure")
	// ErrTransient indicates a retryable delivery failure (e.g., network timeout, 429, or 5xx).
	ErrTransient = errors.New("transient notification failure")
)

type permanentError struct {
	err error
}

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return ErrPermanent }

// MarkPermanent wraps err so the dispatcher does not schedule retries.
func MarkPermanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// IsPermanent reports whether err represents a non-retryable delivery failure.
func IsPermanent(err error) bool {
	return errors.Is(err, ErrPermanent)
}

// Message carries rendered, secret-redacted notification content for delivery.
type Message struct {
	DeliveryID     uuid.UUID
	OrganizationID uuid.UUID
	IncidentID     uuid.UUID
	EventType      string
	Severity       string
	ServiceSlug    string
	Subject        string
	Body           string
}

// ResolvedDestination couples a Destination record with its decrypted secret material.
type ResolvedDestination struct {
	Destination     Destination
	PlaintextSecret string
}

// Adapter delivers formatted notifications to a specific external channel.
type Adapter interface {
	Channel() string
	Send(ctx context.Context, msg Message, dest ResolvedDestination) error
}
