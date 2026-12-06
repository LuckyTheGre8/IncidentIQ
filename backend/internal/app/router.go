package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Dependencies groups repositories and security handlers wired into the API router.
type Dependencies struct {
	Config        config.Config
	Logger        *slog.Logger
	Health        *health.Registry
	Pool          *pgxpool.Pool
	Authenticator auth.Authenticator
}

// NewHandler constructs the full IncidentIQ HTTP handler with security middleware and routes.
func NewHandler(deps Dependencies) http.Handler {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var orgRepo *organizations.Repository
	var svcRepo *services.Repository
	var incRepo *incidents.Repository
	var alertsRepo *alerts.Repository
	var auditRepo *audit.Repository
	var userStore auth.UserStore
	var auditRecorder auth.AuditRecorder

	if deps.Pool != nil {
		orgRepo = organizations.NewRepository(deps.Pool)
		svcRepo = services.NewRepository(deps.Pool)
		incRepo = incidents.NewRepository(deps.Pool)
		alertsRepo = alerts.NewRepository(deps.Pool)
		auditRepo = audit.NewRepository(deps.Pool)
		userStore = orgRepo
		auditRecorder = auditRepo
	}

	apiLimiter := security.NewRateLimiter(deps.Config.RateLimitRPS, deps.Config.RateLimitBurst)
	webhookLimiter := security.NewRateLimiter(deps.Config.WebhookRateLimitRPS, deps.Config.WebhookRateLimitBurst)

	authChain := func(h http.Handler) http.Handler {
		return httpserver.Chain(
			h,
			apiLimiter.Middleware,
			auth.RequireAuth(deps.Authenticator, logger),
			auth.ResolveUser(userStore, logger),
		)
	}

	orgPerm := func(perm auth.Permission, h http.Handler) http.Handler {
		return httpserver.Chain(
			h,
			apiLimiter.Middleware,
			auth.RequireAuth(deps.Authenticator, logger),
			auth.ResolveUser(userStore, logger),
			auth.RequireOrgPermission(userStore, auditRecorder, perm, logger),
		)
	}

	var sourceLookup security.WebhookSourceSecretLookup
	if alertsRepo != nil {
		sourceLookup = func(ctx context.Context, rawSourceID string) (string, bool, error) {
			sourceID, parseErr := uuid.Parse(strings.TrimSpace(rawSourceID))
			if parseErr != nil {
				return "", false, parseErr
			}
			_, secretHash, err := alertsRepo.GetActiveSourceByID(ctx, sourceID)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					return "", false, nil
				}
				return "", false, err
			}
			return secretHash, true, nil
		}
	}

	webhookChain := func(h http.Handler) http.Handler {
		return httpserver.Chain(
			h,
			webhookLimiter.Middleware,
			security.WebhookAuthMiddlewareWithSources(deps.Config.WebhookSharedSecret, deps.Config.WebhookMaxBodyBytes, deps.Config.WebhookReplayWindow, logger, sourceLookup),
		)
	}

	var healthHandler, readyHandler http.HandlerFunc
	if deps.Health != nil {
		healthHandler = deps.Health.LivenessHandler()
		readyHandler = deps.Health.ReadinessHandler()
	}

	webhookHandler := alerts.NewWebhookHandler(
		alerts.NewTenantTargetResolver(orgRepo, alertsRepo),
		acceptedOnlyWebhookIngestor{},
		logger,
	)

	router := httpserver.NewRouter(httpserver.RouterOptions{
		HealthHandler: healthHandler,
		ReadyHandler:  readyHandler,
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.Handle("GET /api/v1/me", authChain(auth.MeHandler(userStore)))

			mux.Handle("GET /api/v1/alerts", orgPerm(auth.PermRead, http.HandlerFunc(handleListAlerts(alertsRepo))))

			mux.Handle("GET /api/v1/services", orgPerm(auth.PermRead, http.HandlerFunc(handleListServices(svcRepo))))
			mux.Handle("POST /api/v1/services", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateService(svcRepo, auditRepo))))

			mux.Handle("GET /api/v1/incidents", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidents(incRepo))))
			mux.Handle("POST /api/v1/incidents", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleCreateIncident(deps.Pool, incRepo, auditRepo))))

			mux.Handle("GET /api/v1/audit", orgPerm(auth.PermAuditRead, http.HandlerFunc(handleListAudit(auditRepo))))

			mux.Handle("POST /api/v1/webhooks/alertmanager", webhookChain(webhookHandler))
		},
	})

	return httpserver.Chain(
		router,
		httpserver.RequestID,
		httpserver.SecurityHeaders,
		httpserver.Recover(logger),
		httpserver.AccessLog(logger),
		httpserver.MaxBodyBytes(deps.Config.MaxBodyBytes),
	)
}

func handleListServices(repo *services.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "service repository unavailable")
			return
		}
		items, err := repo.ListServices(r.Context(), tc.OrganizationID, 50, 0)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list services")
			return
		}
		if items == nil {
			items = []services.Service{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateService(repo *services.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Slug        string            `json:"slug"`
		Name        string            `json:"name"`
		Environment string            `json:"environment"`
		Tier        string            `json:"tier"`
		OwnerTeam   string            `json:"owner_team"`
		RunbookURL  string            `json:"runbook_url"`
		Tags        map[string]string `json:"tags"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "service repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		svc, err := repo.CreateService(r.Context(), tc.OrganizationID, services.CreateServiceParams{
			Slug:        body.Slug,
			Name:        body.Name,
			Environment: body.Environment,
			Tier:        body.Tier,
			OwnerTeam:   body.OwnerTeam,
			RunbookURL:  body.RunbookURL,
			Tags:        body.Tags,
		})
		if err != nil {
			if errors.Is(err, database.ErrConflict) {
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "service already exists in environment")
				return
			}
			if errors.Is(err, database.ErrConstraintViolation) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service attributes")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create service")
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "service.created",
				ResourceType:   "service",
				ResourceID:     svc.ID.String(),
				Outcome:        "success",
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, svc)
	}
}

func handleListIncidents(repo *incidents.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident repository unavailable")
			return
		}
		items, err := repo.ListIncidents(r.Context(), tc.OrganizationID, 50, 0)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list incidents")
			return
		}
		if items == nil {
			items = []incidents.Incident{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateIncident(pool *pgxpool.Pool, repo *incidents.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || pool == nil || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.Title) == "" || strings.TrimSpace(body.Severity) == "" {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "title and severity are required")
			return
		}

		var created incidents.Incident
		err := database.WithTx(r.Context(), pool, func(tx pgx.Tx) error {
			var txErr error
			created, txErr = repo.CreateIncidentTx(r.Context(), tx, tc.OrganizationID, incidents.CreateIncidentParams{
				Title:       strings.TrimSpace(body.Title),
				Description: strings.TrimSpace(body.Description),
				Severity:    strings.TrimSpace(body.Severity),
			})
			if txErr != nil {
				return txErr
			}
			if auditRepo != nil {
				_, txErr = auditRepo.AppendTx(r.Context(), tx, audit.AppendParams{
					OrganizationID: tc.OrganizationID,
					ActorUserID:    &tc.UserID,
					ActorType:      "user",
					Action:         "incident.created",
					ResourceType:   "incident",
					ResourceID:     created.ID.String(),
					Outcome:        "success",
				})
			}
			return txErr
		})
		if err != nil {
			if errors.Is(err, database.ErrConstraintViolation) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident fields")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create incident")
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, created)
	}
}

func handleListAudit(repo *audit.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "audit repository unavailable")
			return
		}
		items, err := repo.ListByOrganization(r.Context(), tc.OrganizationID, 50, 0)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list audit events")
			return
		}
		if items == nil {
			items = []audit.Event{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleListAlerts(repo *alerts.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "alerts repository unavailable")
			return
		}
		items, err := repo.ListEventsByOrg(r.Context(), tc.OrganizationID, 50, 0)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list alert events")
			return
		}
		if items == nil {
			items = []alerts.AlertEvent{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

// acceptedOnlyWebhookIngestor is replaced by the transactional alerts.IngestionService in Commit 43.
type acceptedOnlyWebhookIngestor struct{}

func (acceptedOnlyWebhookIngestor) IngestAlertmanagerWebhook(_ context.Context, target alerts.WebhookTarget, payload alerts.AlertmanagerWebhookPayload, _ string) (alerts.WebhookIngestResult, error) {
	return alerts.WebhookIngestResult{
		Status:         "accepted",
		OrganizationID: target.OrganizationID,
		Accepted:       len(payload.Alerts),
	}, nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, "request body exceeds maximum allowed size")
			return false
		}
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid JSON body")
		return false
	}
	return true
}
