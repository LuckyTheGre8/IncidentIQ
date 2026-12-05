package telemetry

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const ContractVersion = "v1"

// ServiceMetadata describes immutable service identity and deployment marker metadata.
type ServiceMetadata struct {
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace"`
	ServiceVersion   string `json:"service_version"`
	Environment      string `json:"deployment_environment"`
	DeploymentID     string `json:"deployment_id"`
	CommitSHA        string `json:"commit_sha"`
	OwnerTeam        string `json:"owner_team"`
	ContractVersion  string `json:"telemetry_contract_version"`
	StartedAt        string `json:"started_at"`
}

// ConfigFromEnv builds a consistent telemetry Config for a demo service.
func ConfigFromEnv(serviceName string) Config {
	return Config{
		ServiceName:      serviceName,
		ServiceNamespace: envOrDefault("SERVICE_NAMESPACE", "incidentiq-demo"),
		ServiceVersion:   envOrDefault("SERVICE_VERSION", "0.1.0"),
		Environment:      envOrDefault("DEPLOYMENT_ENVIRONMENT", "demo"),
		DeploymentID:     envOrDefault("DEPLOYMENT_ID", "deploy-local-001"),
		CommitSHA:        envOrDefault("DEPLOYMENT_COMMIT", "local-dev"),
		OwnerTeam:        envOrDefault("SERVICE_OWNER", "demo-platform"),
		OTLPEndpoint:     strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// Metadata returns the ServiceMetadata snapshot for this runtime.
func (r *Runtime) Metadata() ServiceMetadata {
	return r.metadata
}

// MetadataHandler exposes GET /metadata returning service identity and deployment marker info.
func (r *Runtime) MetadataHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(r.metadata)
	}
}

// EmitDeploymentMarker records a traced deployment marker span and correlated JSON log event.
func (r *Runtime) EmitDeploymentMarker(ctx context.Context) {
	if r == nil || r.Tracer == nil {
		return
	}
	ctx, span := r.Tracer.Start(ctx, "deployment.marker",
		trace.WithAttributes(
			attribute.String("service.name", r.metadata.ServiceName),
			attribute.String("service.version", r.metadata.ServiceVersion),
			attribute.String("deployment.environment.name", r.metadata.Environment),
			attribute.String("deployment.id", r.metadata.DeploymentID),
			attribute.String("vcs.commit.sha", r.metadata.CommitSHA),
			attribute.String("service.owner", r.metadata.OwnerTeam),
		),
	)
	defer span.End()

	if r.Logger != nil {
		r.Logger.InfoContext(ctx, "deployment_marker",
			"event.kind", "deployment",
			"deployment.id", r.metadata.DeploymentID,
			"commit_sha", r.metadata.CommitSHA,
			"owner_team", r.metadata.OwnerTeam,
			"started_at", r.metadata.StartedAt,
		)
	}
}

func buildMetadata(cfg Config) ServiceMetadata {
	return ServiceMetadata{
		ServiceName:      cfg.ServiceName,
		ServiceNamespace: cfg.ServiceNamespace,
		ServiceVersion:   cfg.ServiceVersion,
		Environment:      cfg.Environment,
		DeploymentID:     cfg.DeploymentID,
		CommitSHA:        cfg.CommitSHA,
		OwnerTeam:        cfg.OwnerTeam,
		ContractVersion:  ContractVersion,
		StartedAt:        time.Now().UTC().Format(time.RFC3339),
	}
}
