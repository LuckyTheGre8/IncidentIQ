package correlation

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/google/uuid"
)

// ChangeCorrelationConfig bounds how deployment and configuration changes are matched
// against an incident start window.
type ChangeCorrelationConfig struct {
	LookbackWindow time.Duration
	PostWindow     time.Duration
}

// DefaultChangeCorrelationConfig returns conservative time bounds for change proximity correlation.
func DefaultChangeCorrelationConfig() ChangeCorrelationConfig {
	return ChangeCorrelationConfig{
		LookbackWindow: 60 * time.Minute,
		PostWindow:     5 * time.Minute,
	}
}

// EvaluateDeploymentCandidate deterministically evaluates whether a change event is plausibly
// correlated with an incident on rootServiceID in rootEnv, rejecting false-positive scopes.
// Returned findings always set IsCausalProof = false.
func EvaluateDeploymentCandidate(
	incidentOpenedAt time.Time,
	rootServiceID uuid.UUID,
	rootSlug string,
	rootEnv string,
	neighborInfo map[uuid.UUID]string,
	cand DeploymentEvent,
	cfg ChangeCorrelationConfig,
) (Finding, bool) {
	if cfg.LookbackWindow <= 0 {
		cfg.LookbackWindow = 60 * time.Minute
	}
	if cfg.PostWindow < 0 {
		cfg.PostWindow = 0
	}

	if !strings.EqualFold(strings.TrimSpace(cand.Environment), strings.TrimSpace(rootEnv)) {
		return Finding{}, false
	}

	relationLabel := ""
	score := 0.0
	isSameService := cand.ServiceID == rootServiceID
	if isSameService {
		relationLabel = fmt.Sprintf("same service %q", rootSlug)
		score = 0.80
	} else if rel, ok := neighborInfo[cand.ServiceID]; ok {
		relationLabel = rel
		score = 0.55
	} else {
		// Unrelated service with no topology relationship is rejected cleanly.
		return Finding{}, false
	}

	winStart := incidentOpenedAt.UTC().Add(-cfg.LookbackWindow)
	winEnd := incidentOpenedAt.UTC().Add(cfg.PostWindow)
	depTime := cand.DeployedAt.UTC()
	if depTime.Before(winStart) || depTime.After(winEnd) {
		return Finding{}, false
	}

	// Slightly adjust heuristic proximity score by time distance (bounded [0.25, 0.90]).
	delta := incidentOpenedAt.UTC().Sub(depTime)
	if delta < 0 {
		delta = -delta
		// Deployments slightly after incident start receive lower correlation weight than preceding changes.
		score -= 0.15
	}
	fraction := float64(delta) / float64(cfg.LookbackWindow)
	score = math.Max(0.25, math.Min(0.90, score-(0.25*fraction)))

	corrType := TypeDeploymentProximity
	ruleName := "deployment_window_proximity"
	if cand.ChangeType == "config_change" || cand.ChangeType == "feature_flag" {
		corrType = TypeConfigChangeProximity
		ruleName = "config_change_window_proximity"
	}
	if !isSameService {
		ruleName = "dependency_" + ruleName
	}

	commitNote := ""
	if cand.CommitSHA != "" {
		commitNote = fmt.Sprintf(", commit=%s", cand.CommitSHA)
	}
	deltaDesc := fmt.Sprintf("%s before incident start", incidentOpenedAt.UTC().Sub(depTime).Round(time.Second))
	if depTime.After(incidentOpenedAt.UTC()) {
		deltaDesc = fmt.Sprintf("%s after incident start", depTime.Sub(incidentOpenedAt.UTC()).Round(time.Second))
	}

	reason := fmt.Sprintf(
		"%s version %s%s on %s (env=%s) occurred %s (window=-%s/+%s). %s",
		cand.ChangeType, cand.Version, commitNote, relationLabel, cand.Environment,
		deltaDesc, cfg.LookbackWindow, cfg.PostWindow, CorrelationDisclaimer,
	)

	depID := cand.ID
	svcID := cand.ServiceID
	return Finding{
		CorrelationKey:      fmt.Sprintf("change:%s", cand.ID.String()),
		CorrelationType:     corrType,
		RuleName:            ruleName,
		Reason:              reason,
		Provenance:          cand.ChangeType,
		ConfidenceLabel:     ConfidenceCorrelated,
		IsCausalProof:       false,
		Disclaimer:          CorrelationDisclaimer,
		RelatedServiceID:    &svcID,
		DeploymentID:        &depID,
		Score:               score,
		EvidenceWindowStart: &winStart,
		EvidenceWindowEnd:   &winEnd,
		Metadata: map[string]any{
			"change_type":  cand.ChangeType,
			"version":      cand.Version,
			"commit_sha":   cand.CommitSHA,
			"actor":        cand.Actor,
			"deployed_at":  depTime.Format(time.RFC3339),
			"same_service": isSameService,
			"environment":  cand.Environment,
		},
	}, true
}

// CorrelateIncidentChanges finds and persists deployment and config-change proximity correlations
// for inc.ServiceID and its 1-hop topology neighbors within cfg time bounds.
func (c *Correlator) CorrelateIncidentChanges(
	ctx context.Context,
	orgID, incidentID uuid.UUID,
	cfg ChangeCorrelationConfig,
) ([]Finding, error) {
	if c == nil || c.pool == nil || c.incRepo == nil || c.svcRepo == nil || c.depStore == nil {
		return nil, errors.New("change correlation dependencies unavailable")
	}
	if cfg.LookbackWindow <= 0 {
		cfg.LookbackWindow = 60 * time.Minute
	}
	if cfg.PostWindow < 0 {
		cfg.PostWindow = 0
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

	serviceIDs := []uuid.UUID{rootSvc.ID}
	neighborInfo := make(map[uuid.UUID]string)
	if c.topo != nil {
		if _, hood, topoErr := c.topo.GetNeighborhood(ctx, orgID, rootSvc.ID, rootSvc.Environment, 1); topoErr == nil {
			for _, up := range hood.Upstream {
				serviceIDs = append(serviceIDs, up.Node.ServiceID)
				neighborInfo[up.Node.ServiceID] = fmt.Sprintf("upstream caller %q (%s)", up.Node.Slug, strings.Join(up.Provenances, ","))
			}
			for _, down := range hood.Downstream {
				serviceIDs = append(serviceIDs, down.Node.ServiceID)
				if _, exists := neighborInfo[down.Node.ServiceID]; !exists {
					neighborInfo[down.Node.ServiceID] = fmt.Sprintf("downstream dependency %q (%s)", down.Node.Slug, strings.Join(down.Provenances, ","))
				}
			}
		}
	}

	winStart := inc.OpenedAt.UTC().Add(-cfg.LookbackWindow)
	winEnd := inc.OpenedAt.UTC().Add(cfg.PostWindow)
	candidates, err := c.depStore.ListInWindow(ctx, orgID, serviceIDs, rootSvc.Environment, winStart, winEnd)
	if err != nil {
		return nil, err
	}

	var out []Finding
	for _, cand := range candidates {
		draft, matched := EvaluateDeploymentCandidate(inc.OpenedAt, rootSvc.ID, rootSvc.Slug, rootSvc.Environment, neighborInfo, cand, cfg)
		if !matched {
			continue
		}
		persisted, err := c.upsertFinding(ctx, orgID, inc.ID, draft)
		if err != nil {
			return nil, err
		}
		out = append(out, persisted)
	}
	return out, nil
}

// CorrelateAll evaluates both topology-neighbor incidents and deployment/change markers for incidentID.
func (c *Correlator) CorrelateAll(ctx context.Context, orgID, incidentID uuid.UUID) ([]Finding, error) {
	if c == nil {
		return nil, errors.New("correlator unavailable")
	}
	if _, err := c.CorrelateRelatedIncidents(ctx, orgID, incidentID, 30*time.Minute); err != nil {
		return nil, err
	}
	if c.depStore != nil {
		if _, err := c.CorrelateIncidentChanges(ctx, orgID, incidentID, DefaultChangeCorrelationConfig()); err != nil {
			return nil, err
		}
	}
	return c.ListIncidentCorrelations(ctx, orgID, incidentID)
}

type repoDeploymentLookup struct {
	repo *deployments.Repository
}

// NewDeploymentLookup wraps a deployments.Repository for use by Correlator.
func NewDeploymentLookup(repo *deployments.Repository) DeploymentLookup {
	if repo == nil {
		return nil
	}
	return repoDeploymentLookup{repo: repo}
}

func (a repoDeploymentLookup) ListInWindow(ctx context.Context, orgID uuid.UUID, serviceIDs []uuid.UUID, environment string, start, end time.Time) ([]DeploymentEvent, error) {
	items, err := a.repo.ListInWindow(ctx, orgID, serviceIDs, environment, start, end)
	if err != nil {
		return nil, err
	}
	out := make([]DeploymentEvent, 0, len(items))
	for _, d := range items {
		out = append(out, DeploymentEvent{
			ID:          d.ID,
			ServiceID:   d.ServiceID,
			Environment: d.Environment,
			ChangeType:  d.ChangeType,
			Version:     d.Version,
			CommitSHA:   d.CommitSHA,
			Summary:     d.Summary,
			Actor:       d.Actor,
			DeployedAt:  d.DeployedAt,
		})
	}
	return out, nil
}
