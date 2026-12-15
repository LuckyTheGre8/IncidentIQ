package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/google/uuid"
)

const headerOrganizationID = "X-Organization-ID"

var (
	// ErrWebhookBadScope indicates malformed tenant/source headers or query parameters.
	ErrWebhookBadScope = errors.New("invalid webhook organization or source scope")
	// ErrWebhookTenantRequired indicates multiple organizations exist and explicit tenant scoping is missing.
	ErrWebhookTenantRequired = errors.New("explicit organization or alert source scope is required")
	// ErrWebhookTenantNotFound indicates the referenced organization or active alert source does not exist.
	ErrWebhookTenantNotFound = errors.New("organization or alert source not found")
	// ErrWebhookSourceMismatch indicates X-Alert-Source-ID does not belong to X-Organization-ID.
	ErrWebhookSourceMismatch = errors.New("alert source does not belong to requested organization")
)

// WebhookTarget identifies the resolved organization and optional alert source for an authenticated webhook.
type WebhookTarget struct {
	OrganizationID uuid.UUID
	AlertSourceID  *uuid.UUID
}

// WebhookIngestResult summarizes the durable acceptance of an Alertmanager webhook batch.
type WebhookIngestResult struct {
	Status         string      `json:"status"`
	OrganizationID uuid.UUID   `json:"organization_id"`
	Accepted       int         `json:"accepted"`
	Deduplicated   int         `json:"deduplicated"`
	AlertEventIDs  []uuid.UUID `json:"alert_event_ids,omitempty"`
}

// WebhookTargetResolver resolves tenant and optional alert source scope for a webhook HTTP request.
type WebhookTargetResolver interface {
	ResolveWebhookTarget(ctx context.Context, r *http.Request) (WebhookTarget, error)
}

// WebhookIngestor persists validated webhook alert events and returns acceptance results.
type WebhookIngestor interface {
	IngestAlertmanagerWebhook(ctx context.Context, target WebhookTarget, payload AlertmanagerWebhookPayload, requestID string) (WebhookIngestResult, error)
}

// TenantTargetResolver resolves webhook organization and alert source targets from PostgreSQL repositories.
type TenantTargetResolver struct {
	orgs   *organizations.Repository
	alerts *Repository
}

// NewTenantTargetResolver constructs a WebhookTargetResolver backed by org and alert repositories.
func NewTenantTargetResolver(orgs *organizations.Repository, alertsRepo *Repository) *TenantTargetResolver {
	return &TenantTargetResolver{orgs: orgs, alerts: alertsRepo}
}

// ResolveWebhookTarget determines the tenant and optional alert source for r, failing closed on ambiguity or mismatch.
func (tr *TenantTargetResolver) ResolveWebhookTarget(ctx context.Context, r *http.Request) (WebhookTarget, error) {
	if tr == nil || tr.orgs == nil {
		return WebhookTarget{}, errors.New("organization repository unavailable")
	}

	var explicitOrgID *uuid.UUID
	if rawOrg := strings.TrimSpace(r.Header.Get(headerOrganizationID)); rawOrg != "" {
		parsed, err := uuid.Parse(rawOrg)
		if err != nil {
			return WebhookTarget{}, fmt.Errorf("%w: invalid %s header", ErrWebhookBadScope, headerOrganizationID)
		}
		explicitOrgID = &parsed
	}

	if rawSource := strings.TrimSpace(r.Header.Get(security.HeaderAlertSourceID)); rawSource != "" {
		sourceID, err := uuid.Parse(rawSource)
		if err != nil {
			return WebhookTarget{}, fmt.Errorf("%w: invalid %s header", ErrWebhookBadScope, security.HeaderAlertSourceID)
		}
		if tr.alerts == nil {
			return WebhookTarget{}, ErrWebhookTenantNotFound
		}
		src, _, err := tr.alerts.GetActiveSourceByID(ctx, sourceID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return WebhookTarget{}, ErrWebhookTenantNotFound
			}
			return WebhookTarget{}, err
		}
		if explicitOrgID != nil && *explicitOrgID != src.OrganizationID {
			return WebhookTarget{}, ErrWebhookSourceMismatch
		}
		return WebhookTarget{
			OrganizationID: src.OrganizationID,
			AlertSourceID:  &src.ID,
		}, nil
	}

	if explicitOrgID != nil {
		org, err := tr.orgs.GetActiveOrganizationByID(ctx, *explicitOrgID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return WebhookTarget{}, ErrWebhookTenantNotFound
			}
			return WebhookTarget{}, err
		}
		return WebhookTarget{OrganizationID: org.ID}, nil
	}

	if slug := strings.TrimSpace(r.URL.Query().Get("organization")); slug != "" {
		org, err := tr.orgs.GetActiveOrganizationBySlug(ctx, slug)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return WebhookTarget{}, ErrWebhookTenantNotFound
			}
			return WebhookTarget{}, err
		}
		return WebhookTarget{OrganizationID: org.ID}, nil
	}

	org, err := tr.orgs.ResolveSingleActiveOrganization(ctx)
	if err != nil {
		if errors.Is(err, organizations.ErrAmbiguousOrganization) {
			return WebhookTarget{}, ErrWebhookTenantRequired
		}
		if errors.Is(err, database.ErrNotFound) {
			return WebhookTarget{}, ErrWebhookTenantNotFound
		}
		return WebhookTarget{}, err
	}
	return WebhookTarget{OrganizationID: org.ID}, nil
}

// WebhookHandler validates Alertmanager webhook payloads, resolves tenant scope, and delegates durable intake.
type WebhookHandler struct {
	resolver WebhookTargetResolver
	ingestor WebhookIngestor
	logger   *slog.Logger
}

// NewWebhookHandler constructs an HTTP handler for authenticated Alertmanager webhooks.
func NewWebhookHandler(resolver WebhookTargetResolver, ingestor WebhookIngestor, logger *slog.Logger) *WebhookHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &WebhookHandler{
		resolver: resolver,
		ingestor: ingestor,
		logger:   logger,
	}
}

// ServeHTTP handles POST /api/v1/webhooks/alertmanager.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.resolver == nil || h.ingestor == nil {
		httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "webhook intake service unavailable")
		return
	}

	payload, err := decodeAlertmanagerPayload(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, "webhook payload exceeds maximum allowed size")
			return
		}
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
		return
	}

	if err := ValidateAlertmanagerPayload(payload); err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
		return
	}

	target, err := h.resolver.ResolveWebhookTarget(r.Context(), r)
	if err != nil {
		switch {
		case errors.Is(err, ErrWebhookBadScope), errors.Is(err, ErrWebhookTenantRequired):
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
		case errors.Is(err, ErrWebhookSourceMismatch):
			httpserver.WriteError(w, r, http.StatusUnauthorized, httpserver.CodeUnauthorized, "webhook source does not match organization")
		case errors.Is(err, ErrWebhookTenantNotFound):
			httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "target organization or alert source not found")
		default:
			logging.FromContext(r.Context(), h.logger).Error("resolve webhook target failed",
				slog.String("request_id", logging.RequestIDFromContext(r.Context())),
				slog.String("error", security.RedactText(err.Error())),
			)
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to resolve webhook target")
		}
		return
	}

	requestID := logging.RequestIDFromContext(r.Context())
	res, err := h.ingestor.IngestAlertmanagerWebhook(r.Context(), target, payload, requestID)
	if err != nil {
		switch {
		case errors.Is(err, ErrBatchLimitExceeded):
			httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, err.Error())
		case errors.Is(err, ErrBackpressureActive):
			w.Header().Set("Retry-After", "5")
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, "backpressure_active", err.Error())
		default:
			logging.FromContext(r.Context(), h.logger).Error("webhook ingestion failed",
				slog.String("request_id", requestID),
				slog.String("organization_id", target.OrganizationID.String()),
				slog.String("error", security.RedactText(err.Error())),
			)
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to persist webhook alert events")
		}
		return
	}

	if res.Status == "" {
		res.Status = "accepted"
	}
	res.OrganizationID = target.OrganizationID
	httpserver.WriteJSON(w, http.StatusAccepted, res)
}

func decodeAlertmanagerPayload(body io.Reader) (AlertmanagerWebhookPayload, error) {
	if body == nil {
		return AlertmanagerWebhookPayload{}, errors.New("empty webhook payload")
	}
	dec := json.NewDecoder(body)
	var payload AlertmanagerWebhookPayload
	if err := dec.Decode(&payload); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return AlertmanagerWebhookPayload{}, err
		}
		return AlertmanagerWebhookPayload{}, errors.New("invalid JSON webhook payload")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return AlertmanagerWebhookPayload{}, errors.New("webhook payload must contain a single JSON object")
	}
	return payload, nil
}
