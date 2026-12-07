package correlation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	TypeAlertGroup            = "alert_group"
	TypeTopologyDependency    = "topology_dependency"
	TypeDeploymentProximity   = "deployment_proximity"
	TypeConfigChangeProximity = "config_change_proximity"

	ConfidenceConfirmedLink = "confirmed_link"
	ConfidenceCorrelated    = "correlated_heuristic"
	ConfidenceHypothesis    = "hypothesis_only"

	// CorrelationDisclaimer explicitly states that correlation findings are not proof of causation.
	CorrelationDisclaimer = "Temporal and topological proximity indicates correlation only, not proof of causation."
)

// ServiceIdentity holds normalized service/cluster/namespace/environment identifiers from telemetry labels.
type ServiceIdentity struct {
	ServiceSlug  string `json:"service_slug,omitempty"`
	Environment  string `json:"environment,omitempty"`
	Cluster      string `json:"cluster,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	DeploymentID string `json:"deployment_id,omitempty"`
}

// Finding represents a persisted, explainable correlation record attached to an incident.
// IsCausalProof is always false.
type Finding struct {
	ID                  uuid.UUID      `json:"id"`
	OrganizationID      uuid.UUID      `json:"organization_id"`
	IncidentID          uuid.UUID      `json:"incident_id"`
	CorrelationKey      string         `json:"correlation_key"`
	CorrelationType     string         `json:"correlation_type"`
	RuleName            string         `json:"rule_name"`
	Reason              string         `json:"reason"`
	Provenance          string         `json:"provenance,omitempty"`
	ConfidenceLabel     string         `json:"confidence_label"`
	IsCausalProof       bool           `json:"is_causal_proof"`
	Disclaimer          string         `json:"disclaimer"`
	RelatedServiceID    *uuid.UUID     `json:"related_service_id,omitempty"`
	RelatedIncidentID   *uuid.UUID     `json:"related_incident_id,omitempty"`
	DeploymentID        *uuid.UUID     `json:"deployment_id,omitempty"`
	Score               float64        `json:"score"`
	EvidenceWindowStart *time.Time     `json:"evidence_window_start,omitempty"`
	EvidenceWindowEnd   *time.Time     `json:"evidence_window_end,omitempty"`
	Metadata            map[string]any `json:"metadata"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// NormalizeServiceIdentity extracts canonical lowercase identity tokens from alert labels
// and optional registered service metadata.
func NormalizeServiceIdentity(labels map[string]string, svc *services.Service) ServiceIdentity {
	id := ServiceIdentity{
		ServiceSlug:  firstNormalizedLabel(labels, "service_name", "service", "app", "job"),
		Environment:  firstNormalizedLabel(labels, "deployment_environment_name", "deployment_environment", "env", "environment"),
		Cluster:      firstNormalizedLabel(labels, "cluster", "k8s_cluster", "kube_cluster"),
		Namespace:    firstNormalizedLabel(labels, "namespace", "k8s_namespace", "service_namespace"),
		DeploymentID: firstNormalizedLabel(labels, "deployment_id", "deployment", "service_version"),
	}
	if svc != nil {
		if id.ServiceSlug == "" {
			id.ServiceSlug = strings.ToLower(strings.TrimSpace(svc.Slug))
		}
		if id.Environment == "" {
			id.Environment = strings.ToLower(strings.TrimSpace(svc.Environment))
		}
	}
	return id
}

func firstNormalizedLabel(labels map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.ToLower(strings.TrimSpace(labels[k])); v != "" {
			return v
		}
	}
	return ""
}

// ExplainAlertCorrelation produces a deterministic rule name and human-readable reason for grouping an alert.
func ExplainAlertCorrelation(strategy incidents.GroupingStrategy, id ServiceIdentity, fingerprint string, window time.Duration) (ruleName, reason string) {
	scopeParts := make([]string, 0, 4)
	if id.ServiceSlug != "" {
		scopeParts = append(scopeParts, "service="+id.ServiceSlug)
	}
	if id.Environment != "" {
		scopeParts = append(scopeParts, "env="+id.Environment)
	}
	if id.Cluster != "" {
		scopeParts = append(scopeParts, "cluster="+id.Cluster)
	}
	if id.Namespace != "" {
		scopeParts = append(scopeParts, "namespace="+id.Namespace)
	}
	scopeText := strings.Join(scopeParts, ", ")
	if scopeText == "" {
		scopeText = "unscoped service"
	}

	switch strategy {
	case incidents.GroupByServiceAlertName:
		return "alert_service_name_window",
			fmt.Sprintf("Alert grouped by matching service + alertname identity (%s, fingerprint=%s) within %s window.", scopeText, fingerprint, window)
	case incidents.GroupByService:
		return "alert_service_window",
			fmt.Sprintf("Alert grouped by normalized service identity (%s, fingerprint=%s) within %s window.", scopeText, fingerprint, window)
	default:
		return "alert_fingerprint_window",
			fmt.Sprintf("Alert grouped by deterministic fingerprint (%s; %s) within %s window.", fingerprint, scopeText, window)
	}
}

// Correlator evaluates deterministic alert grouping, topology dependencies, and change markers.
type Correlator struct {
	pool     *pgxpool.Pool
	incRepo  *incidents.Repository
	svcRepo  *services.Repository
	topo     *topology.Builder
	depStore DeploymentLookup
	logger   *slog.Logger
}

// DeploymentLookup decouples correlation from deployments package write concerns while allowing change queries.
type DeploymentLookup interface {
	ListInWindow(ctx context.Context, orgID uuid.UUID, serviceIDs []uuid.UUID, environment string, start, end time.Time) ([]DeploymentEvent, error)
}

// DeploymentEvent summarizes a recorded deployment or configuration change marker for correlation.
type DeploymentEvent struct {
	ID          uuid.UUID
	ServiceID   uuid.UUID
	Environment string
	ChangeType  string
	Version     string
	CommitSHA   string
	Summary     string
	Actor       string
	DeployedAt  time.Time
}

// NewCorrelator constructs a deterministic incident correlation engine.
func NewCorrelator(
	pool *pgxpool.Pool,
	incRepo *incidents.Repository,
	svcRepo *services.Repository,
	topo *topology.Builder,
	depStore DeploymentLookup,
	logger *slog.Logger,
) *Correlator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Correlator{
		pool:     pool,
		incRepo:  incRepo,
		svcRepo:  svcRepo,
		topo:     topo,
		depStore: depStore,
		logger:   logger,
	}
}

// RecordAlertGroupFinding persists an explainable alert_group correlation record for an incident.
func (c *Correlator) RecordAlertGroupFinding(
	ctx context.Context,
	orgID, incidentID uuid.UUID,
	strategy incidents.GroupingStrategy,
	identity ServiceIdentity,
	fingerprint string,
	window time.Duration,
	alertTS time.Time,
) (Finding, error) {
	if c == nil || c.pool == nil {
		return Finding{}, errors.New("correlation pool unavailable")
	}
	ruleName, reason := ExplainAlertCorrelation(strategy, identity, fingerprint, window)
	winEnd := alertTS.UTC().Add(window)
	meta := map[string]any{
		"fingerprint":   fingerprint,
		"service_slug":  identity.ServiceSlug,
		"environment":   identity.Environment,
		"cluster":       identity.Cluster,
		"namespace":     identity.Namespace,
		"deployment_id": identity.DeploymentID,
	}
	return c.upsertFinding(ctx, orgID, incidentID, Finding{
		CorrelationKey:      fmt.Sprintf("alert_group:%s:%s", ruleName, fingerprint),
		CorrelationType:     TypeAlertGroup,
		RuleName:            ruleName,
		Reason:              reason,
		Provenance:          "deterministic_rule",
		ConfidenceLabel:     ConfidenceConfirmedLink,
		IsCausalProof:       false,
		Score:               1.0,
		EvidenceWindowStart: &alertTS,
		EvidenceWindowEnd:   &winEnd,
		Metadata:            meta,
	})
}

// CorrelateRelatedIncidents identifies active or recent incidents on direct topology neighbors
// within the same environment and time window around inc.OpenedAt.
func (c *Correlator) CorrelateRelatedIncidents(
	ctx context.Context,
	orgID, incidentID uuid.UUID,
	window time.Duration,
) ([]Finding, error) {
	if c == nil || c.pool == nil || c.incRepo == nil || c.svcRepo == nil || c.topo == nil {
		return nil, errors.New("correlation dependencies unavailable")
	}
	if window <= 0 {
		window = 30 * time.Minute
	}

	inc, err := c.incRepo.GetIncidentByID(ctx, orgID, incidentID)
	if err != nil {
		return nil, err
	}
	if inc.ServiceID == nil {
		return []Finding{}, nil
	}

	rootSvc, err := c.svcRepo.GetServiceByID(ctx, orgID, *inc.ServiceID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return []Finding{}, nil
		}
		return nil, err
	}

	_, hood, err := c.topo.GetNeighborhood(ctx, orgID, rootSvc.ID, rootSvc.Environment, 1)
	if err != nil {
		if errors.Is(err, topology.ErrServiceNotInGraph) {
			return []Finding{}, nil
		}
		return nil, err
	}

	type neighborRelation struct {
		direction   string
		node        topology.Node
		provenances []string
	}
	neighborByID := make(map[uuid.UUID]neighborRelation)
	for _, up := range hood.Upstream {
		neighborByID[up.Node.ServiceID] = neighborRelation{
			direction:   "upstream_caller",
			node:        up.Node,
			provenances: up.Provenances,
		}
	}
	for _, down := range hood.Downstream {
		neighborByID[down.Node.ServiceID] = neighborRelation{
			direction:   "downstream_dependency",
			node:        down.Node,
			provenances: down.Provenances,
		}
	}
	if len(neighborByID) == 0 {
		return []Finding{}, nil
	}

	winStart := inc.OpenedAt.UTC().Add(-window)
	winEnd := inc.OpenedAt.UTC().Add(window)
	candidates, err := c.incRepo.ListIncidents(ctx, orgID, 100, 0)
	if err != nil {
		return nil, err
	}

	var results []Finding
	for _, other := range candidates {
		if other.ID == inc.ID || other.ServiceID == nil {
			continue
		}
		rel, ok := neighborByID[*other.ServiceID]
		if !ok {
			// Unrelated services without a topology edge are intentionally excluded.
			continue
		}
		if other.OpenedAt.UTC().Before(winStart) || other.OpenedAt.UTC().After(winEnd) {
			// Incidents outside the correlation window are intentionally excluded.
			continue
		}

		provStr := strings.Join(rel.provenances, ",")
		delta := other.OpenedAt.UTC().Sub(inc.OpenedAt.UTC())
		reason := fmt.Sprintf(
			"Incident #%d on %s %q (env=%s, provenance=%s) opened within %s (%s) of this incident. %s",
			other.IncidentNumber, rel.direction, rel.node.Slug, rootSvc.Environment, provStr, window, delta.Round(time.Second), CorrelationDisclaimer,
		)

		relSvcID := rel.node.ServiceID
		relIncID := other.ID
		finding, upErr := c.upsertFinding(ctx, orgID, inc.ID, Finding{
			CorrelationKey:      fmt.Sprintf("topology_incident:%s", other.ID.String()),
			CorrelationType:     TypeTopologyDependency,
			RuleName:            "topology_neighbor_window",
			Reason:              reason,
			Provenance:          provStr,
			ConfidenceLabel:     ConfidenceCorrelated,
			IsCausalProof:       false,
			RelatedServiceID:    &relSvcID,
			RelatedIncidentID:   &relIncID,
			Score:               0.75,
			EvidenceWindowStart: &winStart,
			EvidenceWindowEnd:   &winEnd,
			Metadata: map[string]any{
				"direction":               rel.direction,
				"neighbor_slug":           rel.node.Slug,
				"environment":             rootSvc.Environment,
				"edge_provenances":        rel.provenances,
				"related_incident_number": other.IncidentNumber,
				"related_incident_opened": other.OpenedAt.UTC().Format(time.RFC3339),
			},
		})
		if upErr != nil {
			return nil, upErr
		}
		results = append(results, finding)
	}

	return results, nil
}

// ListIncidentCorrelations lists persisted correlation findings strictly scoped to orgID and incidentID.
func (c *Correlator) ListIncidentCorrelations(ctx context.Context, orgID, incidentID uuid.UUID) ([]Finding, error) {
	if c == nil || c.pool == nil {
		return nil, errors.New("correlation pool unavailable")
	}
	rows, err := c.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, correlation_key, correlation_type, rule_name, reason,
		       provenance, confidence_label, is_causal_proof, related_service_id, related_incident_id,
		       deployment_id, score, evidence_window_start, evidence_window_end, metadata, created_at, updated_at
		FROM incident_correlations
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY score DESC, created_at ASC
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list incident correlations: %w", err)
	}
	defer rows.Close()

	var out []Finding
	for rows.Next() {
		f, scanErr := scanFindingRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan correlation finding: %w", scanErr)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (c *Correlator) upsertFinding(ctx context.Context, orgID, incidentID uuid.UUID, in Finding) (Finding, error) {
	// Always force IsCausalProof to false at both application and DB boundaries.
	in.IsCausalProof = false
	meta := in.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return Finding{}, fmt.Errorf("marshal correlation metadata: %w", err)
	}

	row := c.pool.QueryRow(ctx, `
		INSERT INTO incident_correlations (
			id, organization_id, incident_id, correlation_key, correlation_type, rule_name, reason,
			provenance, confidence_label, is_causal_proof, related_service_id, related_incident_id,
			deployment_id, score, evidence_window_start, evidence_window_end, metadata
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT (organization_id, incident_id, correlation_key)
		DO UPDATE SET
			rule_name = EXCLUDED.rule_name,
			reason = EXCLUDED.reason,
			provenance = EXCLUDED.provenance,
			confidence_label = EXCLUDED.confidence_label,
			score = EXCLUDED.score,
			evidence_window_start = EXCLUDED.evidence_window_start,
			evidence_window_end = EXCLUDED.evidence_window_end,
			metadata = EXCLUDED.metadata,
			updated_at = NOW()
		RETURNING id, organization_id, incident_id, correlation_key, correlation_type, rule_name, reason,
		          provenance, confidence_label, is_causal_proof, related_service_id, related_incident_id,
		          deployment_id, score, evidence_window_start, evidence_window_end, metadata, created_at, updated_at
	`, uuid.New(), orgID, incidentID, in.CorrelationKey, in.CorrelationType, in.RuleName, in.Reason,
		in.Provenance, in.ConfidenceLabel, in.RelatedServiceID, in.RelatedIncidentID, in.DeploymentID,
		in.Score, in.EvidenceWindowStart, in.EvidenceWindowEnd, metaJSON)
	f, err := scanFindingRow(row)
	if err != nil {
		return Finding{}, database.MapPgError("upsert incident correlation", err)
	}
	return f, nil
}

func scanFindingRow(row pgx.Row) (Finding, error) {
	var f Finding
	var rawMeta []byte
	if err := row.Scan(
		&f.ID, &f.OrganizationID, &f.IncidentID, &f.CorrelationKey, &f.CorrelationType,
		&f.RuleName, &f.Reason, &f.Provenance, &f.ConfidenceLabel, &f.IsCausalProof,
		&f.RelatedServiceID, &f.RelatedIncidentID, &f.DeploymentID, &f.Score,
		&f.EvidenceWindowStart, &f.EvidenceWindowEnd, &rawMeta, &f.CreatedAt, &f.UpdatedAt,
	); err != nil {
		return Finding{}, err
	}
	if err := json.Unmarshal(rawMeta, &f.Metadata); err != nil {
		return Finding{}, fmt.Errorf("unmarshal correlation metadata: %w", err)
	}
	f.Disclaimer = CorrelationDisclaimer
	return f, nil
}
