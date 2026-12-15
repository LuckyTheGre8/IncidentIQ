package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ai"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/alerts"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/analytics"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/integrations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/notifications"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/ops"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/slo"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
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
	var jobsRepo *jobs.Repository
	var auditRepo *audit.Repository
	var userStore auth.UserStore
	var auditRecorder auth.AuditRecorder
	var webhookIngestor alerts.WebhookIngestor
	var ingestSvc *alerts.IngestionService
	var incWorkflow *incidents.WorkflowService
	var depRepo *deployments.Repository
	var topoBuilder *topology.Builder
	var correlator *correlation.Correlator
	var evidenceSvc *evidence.Service
	var evidenceProfiles *evidence.ProfileRepository
	var aiSvc *ai.InvestigationService
	var notifRepo *notifications.Repository
	var notifDispatcher *notifications.Dispatcher
	var sloRepo *slo.Repository
	var sloSvc *slo.Service
	var analyticsRepo *analytics.Repository
	var suppressionSvc *alerts.SuppressionService
	var diagSvc *integrations.DiagnosticsService
	var retentionSvc *ops.RetentionService

	if deps.Pool != nil {
		orgRepo = organizations.NewRepository(deps.Pool)
		svcRepo = services.NewRepository(deps.Pool)
		incRepo = incidents.NewRepository(deps.Pool)
		alertsRepo = alerts.NewRepository(deps.Pool)
		jobsRepo = jobs.NewRepository(deps.Pool)
		auditRepo = audit.NewRepository(deps.Pool)
		userStore = orgRepo
		auditRecorder = auditRepo
		ingestSvc = alerts.NewIngestionService(deps.Pool, alertsRepo, svcRepo, jobsRepo, auditRepo, logger)
		ingestSvc.ConfigureControls(deps.Config.IngestionMaxPendingJobs, deps.Config.WebhookBatchMaxAlerts)
		webhookIngestor = ingestSvc
		incWorkflow = incidents.NewWorkflowService(deps.Pool, incRepo, svcRepo, orgRepo, auditRepo, logger)
		depRepo = deployments.NewRepository(deps.Pool, svcRepo)
		topoBuilder = topology.NewBuilder(svcRepo)
		correlator = correlation.NewCorrelator(deps.Pool, incRepo, svcRepo, topoBuilder, correlation.NewDeploymentLookup(depRepo), logger)
		var secretBox *notifications.SecretBox
		if deps.Config.NotificationSecretKey.Value() != "" {
			if sb, sbErr := notifications.NewSecretBox(deps.Config.NotificationSecretKey.Value()); sbErr == nil {
				secretBox = sb
			}
		}
		evidenceSvc = evidence.NewService(deps.Pool, incRepo, svcRepo, auditRepo, evidence.Config{
			PrometheusURL: deps.Config.PrometheusURL,
			LokiURL:       deps.Config.LokiURL,
			TempoURL:      deps.Config.TempoURL,
			GrafanaURL:    deps.Config.GrafanaURL,
			Bounds: evidence.QueryBounds{
				Timeout:    deps.Config.EvidenceQueryTimeout,
				MaxRange:   deps.Config.EvidenceMaxTimeRange,
				MaxResults: deps.Config.EvidenceMaxResults,
			},
		}, logger)
		evidenceProfiles = evidence.NewProfileRepository(deps.Pool, secretBox)
		evidenceSvc.SetProfileRepository(evidenceProfiles)
		aiClient := ai.NewClient(deps.Config.AIEngineURL, deps.Config.AIRequestTimeout)
		aiBuilder := ai.NewPackageBuilder(incRepo, svcRepo, correlator, depRepo, evidenceSvc)
		aiSvc = ai.NewInvestigationService(deps.Pool, aiBuilder, aiClient, incRepo, auditRepo, logger)

		notifRepo = notifications.NewRepository(deps.Pool, secretBox)
		emailAdapter := notifications.NewEmailAdapter(notifications.SMTPConfig{
			Host:     deps.Config.SMTPHost,
			Port:     deps.Config.SMTPPort,
			Username: deps.Config.SMTPUsername,
			Password: deps.Config.SMTPPassword.Value(),
			From:     deps.Config.SMTPFrom,
		}, nil)
		slackAdapter := notifications.NewSlackAdapter(10 * time.Second)
		webhookAdapter := notifications.NewSignedWebhookAdapter(10 * time.Second)
		notifDispatcher = notifications.NewDispatcher(deps.Pool, notifRepo, incRepo, jobsRepo, auditRepo, logger, emailAdapter, slackAdapter, webhookAdapter)
		sloRepo = slo.NewRepository(deps.Pool, svcRepo)
		sloSvc = slo.NewService(deps.Pool, sloRepo)
		analyticsRepo = analytics.NewRepository(deps.Pool, svcRepo, sloSvc)
		suppressionSvc = alerts.NewSuppressionService(deps.Pool, auditRepo)
		diagSvc = integrations.NewDiagnosticsService(
			aiClient,
			deps.Config.AIEngineURL,
			deps.Config.PrometheusURL,
			deps.Config.LokiURL,
			deps.Config.TempoURL,
			evidenceProfiles,
			notifRepo,
			notifDispatcher,
			auditRepo,
		)
		retentionSvc, _ = ops.NewRetentionService(deps.Pool, ops.DefaultRetentionPolicy(), logger)
	}

	apiLimiter := security.NewRateLimiter(deps.Config.RateLimitRPS, deps.Config.RateLimitBurst)
	webhookLimiter := security.NewRateLimiter(deps.Config.WebhookRateLimitRPS, deps.Config.WebhookRateLimitBurst)
	connectionTestLimiter := security.NewRateLimiter(1, 3)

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
		webhookIngestor,
		logger,
	)

	router := httpserver.NewRouter(httpserver.RouterOptions{
		HealthHandler: healthHandler,
		ReadyHandler:  readyHandler,
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.Handle("GET /api/v1/me", authChain(auth.MeHandler(userStore)))

			mux.Handle("GET /api/v1/alerts", orgPerm(auth.PermRead, http.HandlerFunc(handleListAlerts(alertsRepo))))
			mux.Handle("GET /api/v1/alerts/maintenance-windows", orgPerm(auth.PermRead, http.HandlerFunc(handleListMaintenanceWindows(suppressionSvc))))
			mux.Handle("POST /api/v1/alerts/maintenance-windows", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateMaintenanceWindow(suppressionSvc, auditRepo))))
			mux.Handle("GET /api/v1/alerts/inhibitions", orgPerm(auth.PermRead, http.HandlerFunc(handleListInhibitionRules(suppressionSvc))))
			mux.Handle("POST /api/v1/alerts/inhibitions", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateInhibitionRule(suppressionSvc, auditRepo))))
			mux.Handle("GET /api/v1/alerts/noise", orgPerm(auth.PermRead, http.HandlerFunc(handleGetNoiseAnalytics(suppressionSvc))))

			mux.Handle("GET /api/v1/services", orgPerm(auth.PermRead, http.HandlerFunc(handleListServices(svcRepo))))
			mux.Handle("POST /api/v1/services", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateService(svcRepo, auditRepo))))
			mux.Handle("GET /api/v1/services/{serviceID}", orgPerm(auth.PermRead, http.HandlerFunc(handleGetService(svcRepo))))
			mux.Handle("PATCH /api/v1/services/{serviceID}", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handlePatchService(svcRepo, auditRepo))))
			mux.Handle("POST /api/v1/services/{serviceID}/dependencies", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleAddServiceDependency(svcRepo, auditRepo))))
			mux.Handle("GET /api/v1/deployments", orgPerm(auth.PermRead, http.HandlerFunc(handleListDeployments(depRepo))))
			mux.Handle("POST /api/v1/deployments", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateDeployment(depRepo, auditRepo))))
			mux.Handle("GET /api/v1/topology", orgPerm(auth.PermRead, http.HandlerFunc(handleGetTopology(topoBuilder))))

			mux.Handle("GET /api/v1/incidents", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidents(incRepo))))
			mux.Handle("POST /api/v1/incidents", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleCreateIncident(deps.Pool, incRepo, svcRepo, alertsRepo, auditRepo))))
			mux.Handle("GET /api/v1/incidents/templates", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidentTemplates(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/templates", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateIncidentTemplate(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/from-template", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleCreateIncidentFromTemplate(incWorkflow))))
			mux.Handle("GET /api/v1/incidents/{incidentID}", orgPerm(auth.PermRead, http.HandlerFunc(handleGetIncident(incRepo, correlator))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/correlate", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleRunIncidentCorrelation(correlator))))
			mux.Handle("PATCH /api/v1/incidents/{incidentID}", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handlePatchIncident(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/acknowledge", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleIncidentTextAction(incWorkflow, "failed to acknowledge incident", (*incidents.WorkflowService).Acknowledge))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/assign", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleAssignIncident(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/investigate", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleIncidentTextAction(incWorkflow, "failed to move incident to investigating", (*incidents.WorkflowService).Investigate))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/resolve", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleIncidentTextAction(incWorkflow, "failed to resolve incident", (*incidents.WorkflowService).Resolve))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/reopen", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleIncidentTextAction(incWorkflow, "failed to reopen incident", (*incidents.WorkflowService).Reopen))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/close", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleIncidentTextAction(incWorkflow, "failed to close incident", (*incidents.WorkflowService).Close))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/timeline", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidentTimeline(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/timeline", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleAddIncidentComment(incWorkflow))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/action-items", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidentActionItems(incWorkflow))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/action-items", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleCreateIncidentActionItem(incWorkflow))))
			mux.Handle("PATCH /api/v1/incidents/{incidentID}/action-items/{itemID}", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleUpdateIncidentActionItem(incWorkflow))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/evidence", orgPerm(auth.PermRead, http.HandlerFunc(handleGetIncidentEvidence(evidenceSvc))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/evidence", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleCollectIncidentEvidence(evidenceSvc))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/investigations", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleRunIncidentInvestigation(aiSvc))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/investigations", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidentInvestigations(aiSvc))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/investigations/{investigationID}", orgPerm(auth.PermRead, http.HandlerFunc(handleGetIncidentInvestigation(aiSvc))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/postmortems/draft", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleDraftIncidentPostmortem(aiSvc))))
			mux.Handle("GET /api/v1/incidents/{incidentID}/postmortems", orgPerm(auth.PermRead, http.HandlerFunc(handleListIncidentPostmortems(aiSvc))))
			mux.Handle("GET /api/v1/notifications/destinations", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleListNotificationDestinations(notifRepo))))
			mux.Handle("POST /api/v1/notifications/destinations", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleCreateNotificationDestination(notifRepo, auditRepo))))
			mux.Handle("GET /api/v1/telemetry/profiles", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleListTelemetryProfiles(evidenceProfiles))))
			mux.Handle("POST /api/v1/telemetry/profiles", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleCreateTelemetryProfile(evidenceProfiles, auditRepo))))
			mux.Handle("GET /api/v1/integrations/diagnostics", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleGetIntegrationDiagnostics(diagSvc))))
			mux.Handle("POST /api/v1/integrations/test/ai", orgPerm(auth.PermIntegrationsManage, connectionTestLimiter.Middleware(http.HandlerFunc(handleTestAIProvider(diagSvc)))))
			mux.Handle("POST /api/v1/integrations/test/telemetry/{profileID}", orgPerm(auth.PermIntegrationsManage, connectionTestLimiter.Middleware(http.HandlerFunc(handleTestTelemetryProfile(diagSvc)))))
			mux.Handle("POST /api/v1/integrations/test/notifications/{destinationID}", orgPerm(auth.PermIntegrationsManage, connectionTestLimiter.Middleware(http.HandlerFunc(handleTestNotificationDestination(diagSvc)))))
			mux.Handle("GET /api/v1/ops/metrics", orgPerm(auth.PermRead, http.HandlerFunc(handleGetOpsMetrics(ingestSvc, jobsRepo))))
			mux.Handle("POST /api/v1/ops/retention/run", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleRunRetentionPass(retentionSvc, auditRepo))))
			mux.Handle("GET /api/v1/ops/retention/archives", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleListRetentionArchives(retentionSvc))))
			mux.Handle("GET /api/v1/notifications/deliveries", orgPerm(auth.PermRead, http.HandlerFunc(handleListNotificationDeliveries(notifRepo))))
			mux.Handle("POST /api/v1/notifications/deliveries/{deliveryID}/retry", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleRetryNotificationDelivery(notifDispatcher))))
			mux.Handle("POST /api/v1/incidents/{incidentID}/notify", orgPerm(auth.PermIncidentsWrite, http.HandlerFunc(handleNotifyIncident(notifDispatcher))))
			mux.Handle("GET /api/v1/escalations", orgPerm(auth.PermRead, http.HandlerFunc(handleListEscalationPolicies(notifRepo))))
			mux.Handle("POST /api/v1/escalations", orgPerm(auth.PermIntegrationsManage, http.HandlerFunc(handleCreateEscalationPolicy(notifRepo, auditRepo))))
			mux.Handle("GET /api/v1/notifications/preferences", orgPerm(auth.PermRead, http.HandlerFunc(handleListNotificationPreferences(notifRepo))))
			mux.Handle("PUT /api/v1/notifications/preferences", orgPerm(auth.PermRead, http.HandlerFunc(handleUpsertNotificationPreference(notifRepo))))
			mux.Handle("GET /api/v1/slos", orgPerm(auth.PermRead, http.HandlerFunc(handleListSLOs(sloRepo, sloSvc))))
			mux.Handle("POST /api/v1/slos", orgPerm(auth.PermServicesWrite, http.HandlerFunc(handleCreateSLO(sloRepo, auditRepo))))
			mux.Handle("GET /api/v1/slos/{sloID}/compliance", orgPerm(auth.PermRead, http.HandlerFunc(handleGetSLOCompliance(sloSvc))))
			mux.Handle("GET /api/v1/analytics/reliability", orgPerm(auth.PermRead, http.HandlerFunc(handleGetReliabilityReport(analyticsRepo))))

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
		env := strings.TrimSpace(r.URL.Query().Get("environment"))
		items, err := repo.ListServicesByEnvironment(r.Context(), tc.OrganizationID, env, 50, 0)
		if err != nil {
			if errors.Is(err, services.ErrInvalidEnvironment) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				return
			}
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
			if errors.Is(err, services.ErrInvalidEnvironment) ||
				errors.Is(err, services.ErrInvalidTier) ||
				errors.Is(err, database.ErrConstraintViolation) {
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
				RequestID:      logging.RequestIDFromContext(r.Context()),
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, svc)
	}
}

func handleGetService(repo *services.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "service repository unavailable")
			return
		}
		svcID, ok := parsePathUUID(w, r, "serviceID")
		if !ok {
			return
		}
		svc, err := repo.GetServiceByID(r.Context(), tc.OrganizationID, svcID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to load service")
			return
		}
		upstream, downstream, err := repo.ListServiceDependencies(r.Context(), tc.OrganizationID, svcID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to load service dependencies")
			return
		}
		if upstream == nil {
			upstream = []services.Dependency{}
		}
		if downstream == nil {
			downstream = []services.Dependency{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"service":                 svc,
			"upstream_dependencies":   upstream,
			"downstream_dependencies": downstream,
		})
	}
}

func handlePatchService(repo *services.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name       *string           `json:"name"`
		Tier       *string           `json:"tier"`
		OwnerTeam  *string           `json:"owner_team"`
		RunbookURL *string           `json:"runbook_url"`
		Tags       map[string]string `json:"tags"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "service repository unavailable")
			return
		}
		svcID, ok := parsePathUUID(w, r, "serviceID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		updated, err := repo.UpdateService(r.Context(), tc.OrganizationID, svcID, services.UpdateServiceParams{
			Name:       body.Name,
			Tier:       body.Tier,
			OwnerTeam:  body.OwnerTeam,
			RunbookURL: body.RunbookURL,
			Tags:       body.Tags,
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found")
			case errors.Is(err, services.ErrInvalidTier), errors.Is(err, database.ErrConstraintViolation):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to update service")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "service.updated",
				ResourceType:   "service",
				ResourceID:     updated.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"tier":       updated.Tier,
					"owner_team": updated.OwnerTeam,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusOK, updated)
	}
}

func handleAddServiceDependency(repo *services.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		TargetServiceID string `json:"target_service_id"`
		Environment     string `json:"environment"`
		Provenance      string `json:"provenance"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "service repository unavailable")
			return
		}
		sourceID, ok := parsePathUUID(w, r, "serviceID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		targetID, err := uuid.Parse(strings.TrimSpace(body.TargetServiceID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid target_service_id")
			return
		}
		prov := strings.TrimSpace(body.Provenance)
		if prov == "" {
			prov = services.ProvenanceDeclared
		}
		dep, created, err := repo.AddDependencyIdempotent(r.Context(), tc.OrganizationID, sourceID, targetID, body.Environment, prov)
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "source or target service not found")
			case errors.Is(err, services.ErrInvalidEnvironment),
				errors.Is(err, services.ErrInvalidProvenance),
				errors.Is(err, services.ErrSelfDependency),
				errors.Is(err, services.ErrEnvironmentMismatch),
				errors.Is(err, database.ErrConstraintViolation):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to record service dependency")
			}
			return
		}
		if created && auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "service.dependency_added",
				ResourceType:   "service_dependency",
				ResourceID:     dep.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"source_service_id": dep.SourceServiceID.String(),
					"target_service_id": dep.TargetServiceID.String(),
					"environment":       dep.Environment,
					"provenance":        dep.Provenance,
				},
			})
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		httpserver.WriteJSON(w, status, dep)
	}
}

func handleGetTopology(builder *topology.Builder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || builder == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "topology builder unavailable")
			return
		}
		env := strings.TrimSpace(r.URL.Query().Get("environment"))
		rawServiceID := strings.TrimSpace(r.URL.Query().Get("service_id"))
		if rawServiceID != "" {
			serviceID, err := uuid.Parse(rawServiceID)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			depth := 2
			if rawDepth := strings.TrimSpace(r.URL.Query().Get("depth")); rawDepth != "" {
				parsedDepth, convErr := strconv.Atoi(rawDepth)
				if convErr != nil || parsedDepth < 1 || parsedDepth > 3 {
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "depth must be between 1 and 3")
					return
				}
				depth = parsedDepth
			}
			graph, hood, err := builder.GetNeighborhood(r.Context(), tc.OrganizationID, serviceID, env, depth)
			if err != nil {
				switch {
				case errors.Is(err, services.ErrInvalidEnvironment):
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				case errors.Is(err, topology.ErrServiceNotInGraph):
					httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found in topology scope")
				default:
					httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to compute topology neighborhood")
				}
				return
			}
			httpserver.WriteJSON(w, http.StatusOK, map[string]any{
				"graph":        graph,
				"neighborhood": hood,
			})
			return
		}

		graph, err := builder.BuildGraph(r.Context(), tc.OrganizationID, env)
		if err != nil {
			if errors.Is(err, services.ErrInvalidEnvironment) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to build service topology")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"graph": graph})
	}
}

func handleListIncidents(repo *incidents.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident repository unavailable")
			return
		}
		filter := incidents.IncidentFilter{
			Status:   strings.TrimSpace(r.URL.Query().Get("status")),
			Severity: strings.TrimSpace(r.URL.Query().Get("severity")),
			Limit:    50,
		}
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed < 1 || parsed > 200 {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "limit must be between 1 and 200")
				return
			}
			filter.Limit = parsed
		}
		if rawOffset := strings.TrimSpace(r.URL.Query().Get("offset")); rawOffset != "" {
			parsed, err := strconv.Atoi(rawOffset)
			if err != nil || parsed < 0 {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "offset must be >= 0")
				return
			}
			filter.Offset = parsed
		}
		if rawSvc := strings.TrimSpace(r.URL.Query().Get("service_id")); rawSvc != "" {
			parsed, err := uuid.Parse(rawSvc)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			filter.ServiceID = &parsed
		}
		items, err := repo.ListIncidentsFiltered(r.Context(), tc.OrganizationID, filter)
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

func handleCreateIncident(pool *pgxpool.Pool, repo *incidents.Repository, svcRepo *services.Repository, alertsRepo *alerts.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		ServiceID     *string  `json:"service_id"`
		Title         string   `json:"title"`
		Description   string   `json:"description"`
		Severity      string   `json:"severity"`
		AlertEventIDs []string `json:"alert_event_ids"`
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
		title := strings.TrimSpace(body.Title)
		sev := strings.ToLower(strings.TrimSpace(body.Severity))
		if title == "" || sev == "" {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "title and severity are required")
			return
		}
		if !incidents.IsValidSeverity(sev) {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid severity")
			return
		}

		var serviceID *uuid.UUID
		if body.ServiceID != nil && strings.TrimSpace(*body.ServiceID) != "" {
			parsedSvc, err := uuid.Parse(strings.TrimSpace(*body.ServiceID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			if svcRepo != nil {
				if _, err := svcRepo.GetServiceByID(r.Context(), tc.OrganizationID, parsedSvc); err != nil {
					if errors.Is(err, database.ErrNotFound) {
						httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found in organization")
						return
					}
					httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to verify service ownership")
					return
				}
			}
			serviceID = &parsedSvc
		}

		var alertIDs []uuid.UUID
		for _, rawID := range body.AlertEventIDs {
			aid, err := uuid.Parse(strings.TrimSpace(rawID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid alert_event_id")
				return
			}
			if alertsRepo != nil {
				if _, err := alertsRepo.GetEventByID(r.Context(), tc.OrganizationID, aid); err != nil {
					if errors.Is(err, database.ErrNotFound) {
						httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "referenced alert event not found in organization")
						return
					}
					httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to verify alert event")
					return
				}
			}
			alertIDs = append(alertIDs, aid)
		}

		requestID := logging.RequestIDFromContext(r.Context())
		var created incidents.Incident
		err := database.WithTx(r.Context(), pool, func(tx pgx.Tx) error {
			var txErr error
			created, txErr = repo.CreateIncidentTx(r.Context(), tx, tc.OrganizationID, incidents.CreateIncidentParams{
				ServiceID:   serviceID,
				Title:       title,
				Description: security.RedactText(strings.TrimSpace(body.Description)),
				Severity:    sev,
			})
			if txErr != nil {
				return txErr
			}
			for _, aid := range alertIDs {
				if txErr = repo.LinkAlertTx(r.Context(), tx, tc.OrganizationID, created.ID, aid); txErr != nil {
					return txErr
				}
			}
			if _, txErr = repo.AppendTimelineEventTx(r.Context(), tx, tc.OrganizationID, created.ID, &tc.UserID, "user", "incident.created",
				"Incident opened: "+created.Title, requestID, map[string]any{
					"severity":      created.Severity,
					"linked_alerts": len(alertIDs),
				}); txErr != nil {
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
					RequestID:      requestID,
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

func handleGetIncident(repo *incidents.Repository, corr *correlation.Correlator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident repository unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		inc, err := repo.GetIncidentByID(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to load incident")
			return
		}
		linkedAlerts, err := repo.ListIncidentAlerts(r.Context(), tc.OrganizationID, inc.ID, 50)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to load incident alerts")
			return
		}
		if linkedAlerts == nil {
			linkedAlerts = []incidents.IncidentAlertRef{}
		}
		findings := []correlation.Finding{}
		if corr != nil {
			if list, corrErr := corr.ListIncidentCorrelations(r.Context(), tc.OrganizationID, inc.ID); corrErr == nil && list != nil {
				findings = list
			}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"incident":     inc,
			"alerts":       linkedAlerts,
			"correlations": findings,
		})
	}
}

func handleRunIncidentCorrelation(corr *correlation.Correlator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || corr == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "correlation engine unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		findings, err := corr.CorrelateAll(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			writeIncidentWorkflowError(w, r, err, "failed to correlate incident")
			return
		}
		if findings == nil {
			findings = []correlation.Finding{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"correlations": findings})
	}
}

func handleListDeployments(repo *deployments.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "deployments repository unavailable")
			return
		}
		var serviceID *uuid.UUID
		if rawSvc := strings.TrimSpace(r.URL.Query().Get("service_id")); rawSvc != "" {
			parsed, err := uuid.Parse(rawSvc)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			serviceID = &parsed
		}
		env := strings.TrimSpace(r.URL.Query().Get("environment"))
		items, err := repo.ListDeployments(r.Context(), tc.OrganizationID, serviceID, env, 50, 0)
		if err != nil {
			if errors.Is(err, services.ErrInvalidEnvironment) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list deployments")
			return
		}
		if items == nil {
			items = []deployments.Deployment{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateDeployment(repo *deployments.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		ServiceID   string            `json:"service_id"`
		Environment string            `json:"environment"`
		ChangeType  string            `json:"change_type"`
		Version     string            `json:"version"`
		CommitSHA   string            `json:"commit_sha"`
		Summary     string            `json:"summary"`
		Actor       string            `json:"actor"`
		Source      string            `json:"source"`
		Metadata    map[string]string `json:"metadata"`
		DeployedAt  *time.Time        `json:"deployed_at"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "deployments repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		svcID, err := uuid.Parse(strings.TrimSpace(body.ServiceID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
			return
		}
		var deployedAt time.Time
		if body.DeployedAt != nil {
			deployedAt = *body.DeployedAt
		}
		created, err := repo.CreateDeployment(r.Context(), tc.OrganizationID, deployments.CreateParams{
			ServiceID:   svcID,
			Environment: body.Environment,
			ChangeType:  body.ChangeType,
			Version:     body.Version,
			CommitSHA:   body.CommitSHA,
			Summary:     body.Summary,
			Actor:       body.Actor,
			Source:      body.Source,
			Metadata:    body.Metadata,
			DeployedAt:  deployedAt,
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found")
			case errors.Is(err, deployments.ErrInvalidChangeType),
				errors.Is(err, deployments.ErrVersionRequired),
				errors.Is(err, services.ErrInvalidEnvironment),
				errors.Is(err, services.ErrEnvironmentMismatch),
				errors.Is(err, database.ErrConstraintViolation):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to record deployment")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "deployment.recorded",
				ResourceType:   "deployment",
				ResourceID:     created.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"service_id":  created.ServiceID.String(),
					"environment": created.Environment,
					"change_type": created.ChangeType,
					"version":     created.Version,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, created)
	}
}

func handlePatchIncident(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		Title       *string `json:"title"`
		Description *string `json:"description"`
		Severity    *string `json:"severity"`
		Status      *string `json:"status"`
		Reason      string  `json:"reason"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		updated, err := wf.UpdateDetails(r.Context(), tc.OrganizationID, incID, tc.UserID, incidents.UpdateIncidentParams{
			Title:       body.Title,
			Description: body.Description,
			Severity:    body.Severity,
			Status:      body.Status,
			Reason:      body.Reason,
		}, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeIncidentWorkflowError(w, r, err, "failed to update incident")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, updated)
	}
}

type incidentTextActionFn func(wf *incidents.WorkflowService, ctx context.Context, orgID, incidentID, actorUserID uuid.UUID, text, requestID string) (incidents.Incident, error)

func handleIncidentTextAction(wf *incidents.WorkflowService, errMsg string, fn incidentTextActionFn) http.HandlerFunc {
	type reqBody struct {
		Reason  string `json:"reason"`
		Comment string `json:"comment"`
		Summary string `json:"summary"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeOptionalJSONBody(w, r, &body) {
			return
		}
		text := body.Reason
		if strings.TrimSpace(text) == "" {
			text = body.Comment
		}
		if strings.TrimSpace(text) == "" {
			text = body.Summary
		}
		updated, err := fn(wf, r.Context(), tc.OrganizationID, incID, tc.UserID, text, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeIncidentWorkflowError(w, r, err, errMsg)
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, updated)
	}
}

func handleListIncidentTimeline(wf *incidents.WorkflowService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		items, err := wf.ListTimeline(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			writeIncidentWorkflowError(w, r, err, "failed to load incident timeline")
			return
		}
		if items == nil {
			items = []incidents.TimelineEvent{}
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleAddIncidentComment(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		Comment string `json:"comment"`
		Summary string `json:"summary"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		comment := body.Comment
		if strings.TrimSpace(comment) == "" {
			comment = body.Summary
		}
		ev, err := wf.AddComment(r.Context(), tc.OrganizationID, incID, tc.UserID, comment, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeIncidentWorkflowError(w, r, err, "failed to add timeline comment")
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, ev)
	}
}

func handleAssignIncident(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		AssigneeUserID *string `json:"assignee_user_id"`
		ClearAssignee  bool    `json:"clear_assignee"`
		ServiceID      *string `json:"service_id"`
		ClearService   bool    `json:"clear_service"`
		Reason         string  `json:"reason"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}

		params := incidents.AssignParams{
			ClearAssignee: body.ClearAssignee,
			ClearService:  body.ClearService,
			Reason:        body.Reason,
		}
		if body.AssigneeUserID != nil && strings.TrimSpace(*body.AssigneeUserID) != "" {
			uid, err := uuid.Parse(strings.TrimSpace(*body.AssigneeUserID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid assignee_user_id")
				return
			}
			params.AssigneeUserID = &uid
		}
		if body.ServiceID != nil && strings.TrimSpace(*body.ServiceID) != "" {
			sid, err := uuid.Parse(strings.TrimSpace(*body.ServiceID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			params.ServiceID = &sid
		}

		updated, err := wf.Assign(r.Context(), tc.OrganizationID, incID, tc.UserID, params, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeIncidentWorkflowError(w, r, err, "failed to assign incident")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, updated)
	}
}

func writeIncidentWorkflowError(w http.ResponseWriter, r *http.Request, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, incidents.ErrInvalidStatus),
		errors.Is(err, incidents.ErrInvalidSeverity),
		errors.Is(err, incidents.ErrEmptyReason),
		errors.Is(err, incidents.ErrInvalidAssignee),
		errors.Is(err, database.ErrConstraintViolation):
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
	case errors.Is(err, incidents.ErrInvalidTransition):
		httpserver.WriteError(w, r, http.StatusConflict, "invalid_transition", err.Error())
	case errors.Is(err, database.ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident or referenced resource not found")
	default:
		httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, fallbackMsg)
	}
}

func parsePathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(strings.TrimSpace(r.PathValue(name)))
	if err != nil {
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid "+name)
		return uuid.Nil, false
	}
	return id, true
}

func handleGetIncidentEvidence(svc *evidence.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "evidence service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}

		q := r.URL.Query()
		shouldCollect := strings.EqualFold(strings.TrimSpace(q.Get("refresh")), "true") ||
			strings.TrimSpace(q.Get("start")) != "" ||
			strings.TrimSpace(q.Get("end")) != "" ||
			strings.TrimSpace(q.Get("service_id")) != "" ||
			strings.TrimSpace(q.Get("trace_id")) != ""

		if !shouldCollect {
			items, err := svc.ListIncidentEvidence(r.Context(), tc.OrganizationID, incID)
			if err != nil {
				writeEvidenceError(w, r, err, "failed to list incident evidence")
				return
			}
			if items == nil {
				items = []evidence.EvidenceItem{}
			}
			httpserver.WriteJSON(w, http.StatusOK, map[string]any{
				"incident_id": incID,
				"items":       items,
			})
			return
		}

		var req evidence.CollectRequest
		if rawSvcID := strings.TrimSpace(q.Get("service_id")); rawSvcID != "" {
			parsed, err := uuid.Parse(rawSvcID)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			req.ServiceID = &parsed
		}
		if rawStart := strings.TrimSpace(q.Get("start")); rawStart != "" {
			t, err := time.Parse(time.RFC3339, rawStart)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid start timestamp (must be RFC3339)")
				return
			}
			req.Start = t
		}
		if rawEnd := strings.TrimSpace(q.Get("end")); rawEnd != "" {
			t, err := time.Parse(time.RFC3339, rawEnd)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid end timestamp (must be RFC3339)")
				return
			}
			req.End = t
		}
		req.TraceID = strings.TrimSpace(q.Get("trace_id"))
		req.LogSeverity = strings.TrimSpace(q.Get("severity"))
		if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
			parsedLim, err := strconv.Atoi(rawLimit)
			if err != nil || parsedLim < 1 {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "limit must be a positive integer")
				return
			}
			req.Limit = parsedLim
		}

		res, err := svc.CollectIncidentEvidence(r.Context(), tc.OrganizationID, incID, tc.UserID, req, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeEvidenceError(w, r, err, "failed to collect incident evidence")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, res)
	}
}

func handleCollectIncidentEvidence(svc *evidence.Service) http.HandlerFunc {
	type reqBody struct {
		ServiceID       *string    `json:"service_id"`
		Start           *time.Time `json:"start"`
		End             *time.Time `json:"end"`
		MetricTemplates []string   `json:"metric_templates"`
		TraceID         string     `json:"trace_id"`
		LogSeverity     string     `json:"log_severity"`
		Limit           int        `json:"limit"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "evidence service unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeOptionalJSONBody(w, r, &body) {
			return
		}

		var req evidence.CollectRequest
		if body.ServiceID != nil && strings.TrimSpace(*body.ServiceID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(*body.ServiceID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			req.ServiceID = &parsed
		}
		if body.Start != nil {
			req.Start = *body.Start
		}
		if body.End != nil {
			req.End = *body.End
		}
		req.MetricTemplates = body.MetricTemplates
		req.TraceID = body.TraceID
		req.LogSeverity = body.LogSeverity
		req.Limit = body.Limit

		res, err := svc.CollectIncidentEvidence(r.Context(), tc.OrganizationID, incID, tc.UserID, req, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			writeEvidenceError(w, r, err, "failed to collect incident evidence")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, res)
	}
}

func writeEvidenceError(w http.ResponseWriter, r *http.Request, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, evidence.ErrInvalidScope),
		errors.Is(err, evidence.ErrInvalidWindow),
		errors.Is(err, evidence.ErrUnsupportedTemplate),
		errors.Is(err, database.ErrConstraintViolation):
		httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
	case errors.Is(err, database.ErrNotFound):
		httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident or service not found")
	default:
		httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, fallbackMsg)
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

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return writeJSONDecodeError(w, r, err)
	}
	return true
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		return true
	}
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		return writeJSONDecodeError(w, r, err)
	}
	return true
}

func writeJSONDecodeError(w http.ResponseWriter, r *http.Request, err error) bool {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		httpserver.WriteError(w, r, http.StatusRequestEntityTooLarge, httpserver.CodePayloadTooLarge, "request body exceeds maximum allowed size")
		return false
	}
	httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid JSON body")
	return false
}

func handleRunIncidentInvestigation(svc *ai.InvestigationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai investigation service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
			return
		}

		inv, err := svc.RunInvestigation(r.Context(), tc.OrganizationID, incID, tc.UserID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to run ai investigation")
			return
		}

		switch inv.Status {
		case ai.StatusUnavailable:
			httpserver.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": map[string]any{
					"code":       httpserver.CodeServiceUnavailable,
					"message":    "ai provider unavailable; incident preserved and attempt recorded",
					"request_id": logging.RequestIDFromContext(r.Context()),
				},
				"investigation": inv,
			})
			return
		case ai.StatusFailed:
			httpserver.WriteJSON(w, http.StatusBadGateway, map[string]any{
				"error": map[string]any{
					"code":       "bad_gateway",
					"message":    "ai provider returned invalid output; incident preserved and attempt recorded",
					"request_id": logging.RequestIDFromContext(r.Context()),
				},
				"investigation": inv,
			})
			return
		default:
			httpserver.WriteJSON(w, http.StatusCreated, inv)
		}
	}
}

func handleListIncidentInvestigations(svc *ai.InvestigationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai investigation service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
			return
		}

		items, err := svc.ListInvestigations(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list ai investigations")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"incident_id": incID,
			"items":       items,
		})
	}
}

func handleGetIncidentInvestigation(svc *ai.InvestigationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai investigation service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
			return
		}
		invID, err := uuid.Parse(r.PathValue("investigationID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid investigation_id")
			return
		}

		inv, err := svc.GetInvestigation(r.Context(), tc.OrganizationID, incID, invID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "investigation not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to get ai investigation")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, inv)
	}
}

func handleDraftIncidentPostmortem(svc *ai.InvestigationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai postmortem service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
			return
		}

		pm, err := svc.DraftPostmortem(r.Context(), tc.OrganizationID, incID, tc.UserID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			if errors.Is(err, ai.ErrAIUnavailable) {
				httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai postmortem service unavailable")
				return
			}
			if errors.Is(err, ai.ErrAIInvalidOutput) {
				httpserver.WriteError(w, r, http.StatusBadGateway, "bad_gateway", "ai postmortem service returned invalid draft")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to draft postmortem")
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, pm)
	}
}

func handleListIncidentPostmortems(svc *ai.InvestigationService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "ai postmortem service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
			return
		}

		items, err := svc.ListPostmortems(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list postmortems")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"incident_id": incID,
			"items":       items,
		})
	}
}

func handleListNotificationDestinations(repo *notifications.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		items, err := repo.ListDestinations(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list notification destinations")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateNotificationDestination(repo *notifications.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name         string            `json:"name"`
		Channel      string            `json:"channel"`
		TargetConfig map[string]string `json:"target_config"`
		Secret       string            `json:"secret"`
		Enabled      *bool             `json:"enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		dest, err := repo.CreateDestination(r.Context(), tc.OrganizationID, tc.UserID, notifications.CreateDestinationParams{
			Name:         body.Name,
			Channel:      body.Channel,
			TargetConfig: body.TargetConfig,
			Secret:       body.Secret,
			Enabled:      body.Enabled,
		})
		if err != nil {
			switch {
			case errors.Is(err, notifications.ErrInvalidChannel), errors.Is(err, notifications.ErrInvalidTarget):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, notifications.ErrSecretKeyMissing):
				httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "destination name already exists in organization")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create notification destination")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "notification.destination_created",
				ResourceType:   "notification_destination",
				ResourceID:     dest.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"channel":       dest.Channel,
					"secret_masked": dest.SecretMasked,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, dest)
	}
}

func handleListNotificationDeliveries(repo *notifications.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		var incFilter *uuid.UUID
		if rawInc := strings.TrimSpace(r.URL.Query().Get("incident_id")); rawInc != "" {
			parsed, err := uuid.Parse(rawInc)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incident_id")
				return
			}
			incFilter = &parsed
		}
		items, err := repo.ListDeliveries(r.Context(), tc.OrganizationID, incFilter)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list notification deliveries")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleRetryNotificationDelivery(dispatcher *notifications.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || dispatcher == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notification dispatcher unavailable")
			return
		}
		delivID, ok := parsePathUUID(w, r, "deliveryID")
		if !ok {
			return
		}
		updated, err := dispatcher.ReplayDelivery(r.Context(), tc.OrganizationID, delivID, tc.UserID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "delivery not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to replay notification delivery")
			return
		}
		httpserver.WriteJSON(w, http.StatusAccepted, updated)
	}
}

func handleNotifyIncident(dispatcher *notifications.Dispatcher) http.HandlerFunc {
	type reqBody struct {
		DestinationID string `json:"destination_id"`
		DedupKey      string `json:"dedup_key"`
		Note          string `json:"note"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || dispatcher == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notification dispatcher unavailable")
			return
		}
		incID, ok := parsePathUUID(w, r, "incidentID")
		if !ok {
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		destID, err := uuid.Parse(strings.TrimSpace(body.DestinationID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "valid destination_id is required")
			return
		}
		delivery, created, err := dispatcher.EnqueueIncidentNotification(r.Context(), notifications.DispatchRequest{
			OrganizationID: tc.OrganizationID,
			IncidentID:     incID,
			DestinationID:  destID,
			EventType:      notifications.EventManualNotify,
			DedupKey:       body.DedupKey,
			Note:           body.Note,
			ActorUserID:    &tc.UserID,
			RequestID:      logging.RequestIDFromContext(r.Context()),
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident or destination not found")
			case errors.Is(err, notifications.ErrInvalidTarget):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to enqueue notification")
			}
			return
		}
		statusCode := http.StatusAccepted
		if !created {
			statusCode = http.StatusOK
		}
		httpserver.WriteJSON(w, statusCode, delivery)
	}
}

func handleListEscalationPolicies(repo *notifications.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		items, err := repo.ListEscalationPolicies(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list escalation policies")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateEscalationPolicy(repo *notifications.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name          string `json:"name"`
		MinSeverity   string `json:"min_severity"`
		DelayMinutes  int    `json:"delay_minutes"`
		DestinationID string `json:"destination_id"`
		Enabled       *bool  `json:"enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		destID, err := uuid.Parse(strings.TrimSpace(body.DestinationID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "valid destination_id is required")
			return
		}
		policy, err := repo.CreateEscalationPolicy(r.Context(), tc.OrganizationID, notifications.CreateEscalationPolicyParams{
			Name:          body.Name,
			MinSeverity:   body.MinSeverity,
			DelayMinutes:  body.DelayMinutes,
			DestinationID: destID,
			Enabled:       body.Enabled,
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "destination not found")
			case errors.Is(err, notifications.ErrInvalidTarget):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "escalation policy name already exists")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create escalation policy")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "escalation.policy_created",
				ResourceType:   "escalation_policy",
				ResourceID:     policy.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"min_severity":  policy.MinSeverity,
					"delay_minutes": policy.DelayMinutes,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, policy)
	}
}

func handleListNotificationPreferences(repo *notifications.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		items, err := repo.ListUserPreferences(r.Context(), tc.OrganizationID, tc.UserID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list notification preferences")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleUpsertNotificationPreference(repo *notifications.Repository) http.HandlerFunc {
	type reqBody struct {
		EventType string `json:"event_type"`
		Channel   string `json:"channel"`
		Enabled   bool   `json:"enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "notifications repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		pref, err := repo.UpsertPreference(r.Context(), tc.OrganizationID, tc.UserID, body.EventType, body.Channel, body.Enabled)
		if err != nil {
			switch {
			case errors.Is(err, notifications.ErrInvalidChannel), errors.Is(err, notifications.ErrInvalidTarget):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to save notification preference")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, pref)
	}
}

func handleListSLOs(repo *slo.Repository, svc *slo.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "slo repository unavailable")
			return
		}
		var svcID *uuid.UUID
		if rawSvc := strings.TrimSpace(r.URL.Query().Get("service_id")); rawSvc != "" {
			parsed, err := uuid.Parse(rawSvc)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			svcID = &parsed
		}
		defs, err := repo.ListDefinitions(r.Context(), tc.OrganizationID, svcID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list slo definitions")
			return
		}
		var compliance []slo.ComplianceReport
		if svc != nil && strings.EqualFold(r.URL.Query().Get("include_compliance"), "true") {
			compliance, _ = svc.ListComplianceReports(r.Context(), tc.OrganizationID, svcID, time.Now().UTC())
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"items":      defs,
			"compliance": compliance,
		})
	}
}

func handleCreateSLO(repo *slo.Repository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		ServiceID          string   `json:"service_id"`
		Name               string   `json:"name"`
		Description        string   `json:"description"`
		SLIType            string   `json:"sli_type"`
		TargetPercent      float64  `json:"target_percent"`
		WindowDays         int      `json:"window_days"`
		LatencyThresholdMs int      `json:"latency_threshold_ms"`
		ExcludedSeverities []string `json:"excluded_severities"`
		Enabled            *bool    `json:"enabled"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "slo repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		svcID, err := uuid.Parse(strings.TrimSpace(body.ServiceID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "valid service_id is required")
			return
		}
		def, err := repo.CreateDefinition(r.Context(), tc.OrganizationID, slo.CreateDefinitionParams{
			ServiceID:          svcID,
			Name:               body.Name,
			Description:        body.Description,
			SLIType:            body.SLIType,
			TargetPercent:      body.TargetPercent,
			WindowDays:         body.WindowDays,
			LatencyThresholdMs: body.LatencyThresholdMs,
			ExcludedSeverities: body.ExcludedSeverities,
			Enabled:            body.Enabled,
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "service not found")
			case errors.Is(err, slo.ErrInvalidDefinition):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "slo definition name already exists for service")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create slo definition")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "slo.created",
				ResourceType:   "slo_definition",
				ResourceID:     def.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"service_id":     def.ServiceID.String(),
					"sli_type":       def.SLIType,
					"target_percent": def.TargetPercent,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, def)
	}
}

func handleGetSLOCompliance(svc *slo.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "slo service unavailable")
			return
		}
		sloID, ok := parsePathUUID(w, r, "sloID")
		if !ok {
			return
		}
		rep, err := svc.EvaluateDefinition(r.Context(), tc.OrganizationID, sloID, time.Now().UTC())
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "slo definition not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to evaluate slo compliance")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, rep)
	}
}

func handleGetReliabilityReport(repo *analytics.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "analytics repository unavailable")
			return
		}
		windowDays := 30
		if rawDays := strings.TrimSpace(r.URL.Query().Get("window_days")); rawDays != "" {
			parsed, err := strconv.Atoi(rawDays)
			if err != nil || parsed < 1 || parsed > 90 {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "window_days must be between 1 and 90")
				return
			}
			windowDays = parsed
		}
		var svcID *uuid.UUID
		if rawSvc := strings.TrimSpace(r.URL.Query().Get("service_id")); rawSvc != "" {
			parsed, err := uuid.Parse(rawSvc)
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			svcID = &parsed
		}
		rep, err := repo.BuildReliabilityReport(r.Context(), tc.OrganizationID, windowDays, svcID, time.Now().UTC())
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to build reliability report")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, rep)
	}
}

func handleListMaintenanceWindows(svc *alerts.SuppressionService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "suppression service unavailable")
			return
		}
		items, err := svc.ListMaintenanceWindows(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list maintenance windows")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateMaintenanceWindow(svc *alerts.SuppressionService, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name                  string            `json:"name"`
		Reason                string            `json:"reason"`
		ServiceID             string            `json:"service_id"`
		Environment           string            `json:"environment"`
		MatchLabels           map[string]string `json:"match_labels"`
		StartsAt              time.Time         `json:"starts_at"`
		EndsAt                time.Time         `json:"ends_at"`
		AllowCriticalOverride bool              `json:"allow_critical_override"`
		AllowSecurityOverride bool              `json:"allow_security_override"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "suppression service unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		var svcID *uuid.UUID
		if strings.TrimSpace(body.ServiceID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(body.ServiceID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			svcID = &parsed
		}
		win, err := svc.CreateMaintenanceWindow(r.Context(), tc.OrganizationID, tc.UserID, alerts.CreateMaintenanceWindowParams{
			Name:                  body.Name,
			Reason:                body.Reason,
			ServiceID:             svcID,
			Environment:           body.Environment,
			MatchLabels:           body.MatchLabels,
			StartsAt:              body.StartsAt,
			EndsAt:                body.EndsAt,
			AllowCriticalOverride: body.AllowCriticalOverride,
			AllowSecurityOverride: body.AllowSecurityOverride,
		})
		if err != nil {
			switch {
			case errors.Is(err, alerts.ErrInvalidSuppression):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "maintenance window name already exists")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create maintenance window")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "alert.maintenance_window_created",
				ResourceType:   "maintenance_window",
				ResourceID:     win.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"starts_at":               win.StartsAt,
					"ends_at":                 win.EndsAt,
					"allow_critical_override": win.AllowCriticalOverride,
					"allow_security_override": win.AllowSecurityOverride,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, win)
	}
}

func handleListInhibitionRules(svc *alerts.SuppressionService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "suppression service unavailable")
			return
		}
		items, err := svc.ListInhibitionRules(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list inhibition rules")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateInhibitionRule(svc *alerts.SuppressionService, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name                  string            `json:"name"`
		SourceMatchLabels     map[string]string `json:"source_match_labels"`
		TargetMatchLabels     map[string]string `json:"target_match_labels"`
		EqualLabels           []string          `json:"equal_labels"`
		AllowCriticalOverride bool              `json:"allow_critical_override"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "suppression service unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		rule, err := svc.CreateInhibitionRule(r.Context(), tc.OrganizationID, tc.UserID, alerts.CreateInhibitionRuleParams{
			Name:                  body.Name,
			SourceMatchLabels:     body.SourceMatchLabels,
			TargetMatchLabels:     body.TargetMatchLabels,
			EqualLabels:           body.EqualLabels,
			AllowCriticalOverride: body.AllowCriticalOverride,
		})
		if err != nil {
			switch {
			case errors.Is(err, alerts.ErrInvalidSuppression):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "inhibition rule name already exists")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create inhibition rule")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "alert.inhibition_rule_created",
				ResourceType:   "alert_inhibition_rule",
				ResourceID:     rule.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, rule)
	}
}

func handleGetNoiseAnalytics(svc *alerts.SuppressionService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "suppression service unavailable")
			return
		}
		rep, err := svc.ComputeNoiseAnalytics(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to compute alert noise analytics")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, rep)
	}
}

func handleListIncidentTemplates(wf *incidents.WorkflowService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		items, err := wf.ListTemplates(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list incident templates")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateIncidentTemplate(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		Name               string                  `json:"name"`
		Description        string                  `json:"description"`
		DefaultSeverity    string                  `json:"default_severity"`
		DefaultTitlePrefix string                  `json:"default_title_prefix"`
		Checklist          []string                `json:"checklist"`
		RunbookLinks       []incidents.RunbookLink `json:"runbook_links"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		tpl, err := wf.CreateTemplate(r.Context(), tc.OrganizationID, tc.UserID, incidents.CreateTemplateParams{
			Name:               body.Name,
			Description:        body.Description,
			DefaultSeverity:    body.DefaultSeverity,
			DefaultTitlePrefix: body.DefaultTitlePrefix,
			Checklist:          body.Checklist,
			RunbookLinks:       body.RunbookLinks,
		}, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, incidents.ErrInvalidTemplate):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "incident template name already exists")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create incident template")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, tpl)
	}
}

func handleCreateIncidentFromTemplate(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		TemplateID string `json:"template_id"`
		ServiceID  string `json:"service_id"`
		Title      string `json:"title"`
		Severity   string `json:"severity"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		tplID, err := uuid.Parse(strings.TrimSpace(body.TemplateID))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "valid template_id is required")
			return
		}
		var svcID *uuid.UUID
		if strings.TrimSpace(body.ServiceID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(body.ServiceID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid service_id")
				return
			}
			svcID = &parsed
		}
		inc, err := wf.CreateIncidentFromTemplate(r.Context(), tc.OrganizationID, tc.UserID, incidents.CreateFromTemplateParams{
			TemplateID: tplID,
			ServiceID:  svcID,
			Title:      body.Title,
			Severity:   body.Severity,
		}, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "template or service not found")
			case errors.Is(err, incidents.ErrInvalidSeverity):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create incident from template")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, inc)
	}
}

func handleListIncidentActionItems(wf *incidents.WorkflowService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incidentID")
			return
		}
		items, err := wf.ListActionItems(r.Context(), tc.OrganizationID, incID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list action items")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateIncidentActionItem(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		Title          string  `json:"title"`
		Description    string  `json:"description"`
		Priority       string  `json:"priority"`
		AssigneeUserID string  `json:"assignee_user_id"`
		DueAt          *string `json:"due_at"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incidentID")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		var assigneeID *uuid.UUID
		if strings.TrimSpace(body.AssigneeUserID) != "" {
			parsed, err := uuid.Parse(strings.TrimSpace(body.AssigneeUserID))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid assignee_user_id")
				return
			}
			assigneeID = &parsed
		}
		var dueAt *time.Time
		if body.DueAt != nil && strings.TrimSpace(*body.DueAt) != "" {
			parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*body.DueAt))
			if err != nil {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "due_at must be RFC3339 timestamp")
				return
			}
			dueAt = &parsed
		}
		item, err := wf.CreateActionItem(r.Context(), tc.OrganizationID, incID, tc.UserID, incidents.CreateActionItemParams{
			Title:          body.Title,
			Description:    body.Description,
			Priority:       body.Priority,
			AssigneeUserID: assigneeID,
			DueAt:          dueAt,
		}, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "incident not found")
			case errors.Is(err, incidents.ErrInvalidActionItem), errors.Is(err, incidents.ErrInvalidAssignee):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create action item")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusCreated, item)
	}
}

func handleUpdateIncidentActionItem(wf *incidents.WorkflowService) http.HandlerFunc {
	type reqBody struct {
		Title          *string `json:"title"`
		Description    *string `json:"description"`
		Status         *string `json:"status"`
		Priority       *string `json:"priority"`
		AssigneeUserID *string `json:"assignee_user_id"`
		ClearAssignee  bool    `json:"clear_assignee"`
		DueAt          *string `json:"due_at"`
		ClearDueAt     bool    `json:"clear_due_at"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || wf == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "incident workflow service unavailable")
			return
		}
		incID, err := uuid.Parse(r.PathValue("incidentID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid incidentID")
			return
		}
		itemID, err := uuid.Parse(r.PathValue("itemID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid itemID")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		params := incidents.UpdateActionItemParams{
			Title:         body.Title,
			Description:   body.Description,
			Status:        body.Status,
			Priority:      body.Priority,
			ClearAssignee: body.ClearAssignee,
			ClearDueAt:    body.ClearDueAt,
		}
		if body.AssigneeUserID != nil && !body.ClearAssignee {
			trimmed := strings.TrimSpace(*body.AssigneeUserID)
			if trimmed == "" {
				params.ClearAssignee = true
			} else {
				parsed, err := uuid.Parse(trimmed)
				if err != nil {
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid assignee_user_id")
					return
				}
				params.AssigneeUserID = &parsed
			}
		}
		if body.DueAt != nil && !body.ClearDueAt {
			trimmed := strings.TrimSpace(*body.DueAt)
			if trimmed == "" {
				params.ClearDueAt = true
			} else {
				parsed, err := time.Parse(time.RFC3339, trimmed)
				if err != nil {
					httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "due_at must be RFC3339 timestamp")
					return
				}
				params.DueAt = &parsed
			}
		}
		updated, err := wf.UpdateActionItem(r.Context(), tc.OrganizationID, incID, itemID, tc.UserID, params, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "action item or incident not found")
			case errors.Is(err, incidents.ErrInvalidActionItem), errors.Is(err, incidents.ErrInvalidAssignee):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to update action item")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, updated)
	}
}

func handleListTelemetryProfiles(repo *evidence.ProfileRepository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "telemetry profile repository unavailable")
			return
		}
		items, err := repo.ListProfiles(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list telemetry profiles")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}

func handleCreateTelemetryProfile(repo *evidence.ProfileRepository, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		Name          string            `json:"name"`
		BackendType   string            `json:"backend_type"`
		BaseURL       string            `json:"base_url"`
		AuthType      string            `json:"auth_type"`
		Secret        string            `json:"secret"`
		CustomHeaders map[string]string `json:"custom_headers"`
		TimeoutMs     int               `json:"timeout_ms"`
		MaxResults    int               `json:"max_results"`
		Enabled       *bool             `json:"enabled"`
		IsDefault     bool              `json:"is_default"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || repo == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "telemetry profile repository unavailable")
			return
		}
		var body reqBody
		if !decodeJSONBody(w, r, &body) {
			return
		}
		profile, err := repo.CreateProfile(r.Context(), tc.OrganizationID, tc.UserID, evidence.CreateProfileParams{
			Name:          body.Name,
			BackendType:   body.BackendType,
			BaseURL:       body.BaseURL,
			AuthType:      body.AuthType,
			Secret:        body.Secret,
			CustomHeaders: body.CustomHeaders,
			TimeoutMs:     body.TimeoutMs,
			MaxResults:    body.MaxResults,
			Enabled:       body.Enabled,
			IsDefault:     body.IsDefault,
		})
		if err != nil {
			switch {
			case errors.Is(err, evidence.ErrInvalidProfile), errors.Is(err, evidence.ErrSecretSealerMissing):
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
			case errors.Is(err, database.ErrConflict):
				httpserver.WriteError(w, r, http.StatusConflict, "conflict", "telemetry profile name already exists")
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to create telemetry profile")
			}
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "telemetry.profile.created",
				ResourceType:   "telemetry_connection_profile",
				ResourceID:     profile.ID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"backend_type": profile.BackendType,
					"is_default":   profile.IsDefault,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusCreated, profile)
	}
}

func handleGetIntegrationDiagnostics(diagSvc *integrations.DiagnosticsService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || diagSvc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "integration diagnostics service unavailable")
			return
		}
		report, err := diagSvc.BuildDiagnostics(r.Context(), tc.OrganizationID)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to build integration diagnostics")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, report)
	}
}

func handleTestAIProvider(diagSvc *integrations.DiagnosticsService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || diagSvc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "integration diagnostics service unavailable")
			return
		}
		res, err := diagSvc.TestAIProvider(r.Context(), tc.OrganizationID, tc.UserID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to execute AI connection test")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, res)
	}
}

func handleTestTelemetryProfile(diagSvc *integrations.DiagnosticsService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || diagSvc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "integration diagnostics service unavailable")
			return
		}
		profileID, err := uuid.Parse(r.PathValue("profileID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid profileID")
			return
		}
		res, err := diagSvc.TestTelemetryProfile(r.Context(), tc.OrganizationID, tc.UserID, profileID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "telemetry profile not found")
			case errors.Is(err, evidence.ErrSecretSealerMissing):
				httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to test telemetry profile")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, res)
	}
}

func handleTestNotificationDestination(diagSvc *integrations.DiagnosticsService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || diagSvc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "integration diagnostics service unavailable")
			return
		}
		destID, err := uuid.Parse(r.PathValue("destinationID"))
		if err != nil {
			httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, "invalid destinationID")
			return
		}
		res, err := diagSvc.TestNotificationDestination(r.Context(), tc.OrganizationID, tc.UserID, destID, logging.RequestIDFromContext(r.Context()))
		if err != nil {
			switch {
			case errors.Is(err, database.ErrNotFound):
				httpserver.WriteError(w, r, http.StatusNotFound, httpserver.CodeNotFound, "notification destination not found")
			case errors.Is(err, notifications.ErrSecretKeyMissing):
				httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, err.Error())
			default:
				httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to test notification destination")
			}
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, res)
	}
}

func handleGetOpsMetrics(ingestSvc *alerts.IngestionService, jobsRepo *jobs.Repository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snap := ingestSvc.MetricsSnapshot()
		var queueStats jobs.QueueDepthStats
		if jobsRepo != nil {
			if st, err := jobsRepo.QueueDepthStats(r.Context()); err == nil {
				queueStats = st
			}
		}
		backpressureActive := snap.MaxPendingJobs > 0 && int(queueStats.Pending) >= snap.MaxPendingJobs
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{
			"ingestion":           snap,
			"job_queue":           queueStats,
			"backpressure_active": backpressureActive,
		})
	}
}

func handleRunRetentionPass(svc *ops.RetentionService, auditRepo *audit.Repository) http.HandlerFunc {
	type reqBody struct {
		DryRun bool                 `json:"dry_run"`
		Policy *ops.RetentionPolicy `json:"policy"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tc, ok := auth.TenantFromContext(r.Context())
		if !ok || svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "retention service unavailable")
			return
		}
		var body reqBody
		if !decodeOptionalJSONBody(w, r, &body) {
			return
		}
		report, err := svc.RunPass(r.Context(), body.DryRun, time.Now().UTC(), body.Policy)
		if err != nil {
			if errors.Is(err, ops.ErrInvalidRetentionPolicy) {
				httpserver.WriteError(w, r, http.StatusBadRequest, httpserver.CodeBadRequest, err.Error())
				return
			}
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to run retention pass")
			return
		}
		if auditRepo != nil {
			_, _ = auditRepo.Append(r.Context(), audit.AppendParams{
				OrganizationID: tc.OrganizationID,
				ActorUserID:    &tc.UserID,
				ActorType:      "user",
				Action:         "ops.retention.executed",
				ResourceType:   "retention_archive_batch",
				ResourceID:     tc.OrganizationID.String(),
				Outcome:        "success",
				RequestID:      logging.RequestIDFromContext(r.Context()),
				Metadata: map[string]any{
					"dry_run":           report.DryRun,
					"total_deleted":     report.TotalDeleted,
					"protected_skipped": report.TotalProtectedSkipped,
				},
			})
		}
		httpserver.WriteJSON(w, http.StatusOK, report)
	}
}

func handleListRetentionArchives(svc *ops.RetentionService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			httpserver.WriteError(w, r, http.StatusServiceUnavailable, httpserver.CodeServiceUnavailable, "retention service unavailable")
			return
		}
		items, err := svc.ListArchiveBatches(r.Context(), 50)
		if err != nil {
			httpserver.WriteError(w, r, http.StatusInternalServerError, httpserver.CodeInternalError, "failed to list retention archives")
			return
		}
		httpserver.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	}
}
