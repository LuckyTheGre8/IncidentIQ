package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/correlation"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/deployments"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/evidence"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
)

const (
	maxPackageBytes        = 240 * 1024
	maxPackageAlerts       = 25
	maxPackageCorrelations = 25
	maxPackageDeployments  = 20
	maxPackageEvidence     = 40
	maxPackageTimeline     = 25
	deploymentLookback     = 24 * time.Hour
)

// PackageBuilder assembles a bounded, redacted EvidencePackage for an incident.
type PackageBuilder struct {
	incidents    *incidents.Repository
	services     *services.Repository
	correlations *correlation.Correlator
	deployments  *deployments.Repository
	evidence     *evidence.Service
}

// NewPackageBuilder constructs a tenant-scoped EvidencePackage builder.
func NewPackageBuilder(
	incRepo *incidents.Repository,
	svcRepo *services.Repository,
	correlator *correlation.Correlator,
	depRepo *deployments.Repository,
	evSvc *evidence.Service,
) *PackageBuilder {
	return &PackageBuilder{
		incidents:    incRepo,
		services:     svcRepo,
		correlations: correlator,
		deployments:  depRepo,
		evidence:     evSvc,
	}
}

// Build loads bounded incident, service, alert, correlation, deployment, evidence, and timeline data.
func (b *PackageBuilder) Build(ctx context.Context, orgID, incidentID uuid.UUID) (EvidencePackage, error) {
	inc, err := b.incidents.GetIncidentByID(ctx, orgID, incidentID)
	if err != nil {
		return EvidencePackage{}, err
	}

	pkg := EvidencePackage{
		SchemaVersion:      "v1",
		OrganizationID:     orgID.String(),
		IncidentID:         inc.ID.String(),
		IncidentNumber:     inc.IncidentNumber,
		Title:              truncateString(security.RedactText(inc.Title), 300),
		Description:        truncateString(security.RedactText(inc.Description), 4000),
		Severity:           inc.Severity,
		Status:             inc.Status,
		OpenedAt:           inc.OpenedAt.UTC().Format(time.RFC3339),
		Alerts:             []AlertSummary{},
		Correlations:       []CorrelationSummary{},
		Deployments:        []DeploymentSummary{},
		EvidenceItems:      []EvidenceItemSummary{},
		TimelineHighlights: []TimelineHighlight{},
	}

	var serviceEnv string
	var serviceIDs []uuid.UUID
	if inc.ServiceID != nil && b.services != nil {
		if svc, err := b.services.GetServiceByID(ctx, orgID, *inc.ServiceID); err == nil {
			svcIDStr := svc.ID.String()
			pkg.Service = &ServiceContext{
				ServiceID:   &svcIDStr,
				Slug:        truncateString(svc.Slug, 128),
				Name:        truncateString(security.RedactText(svc.Name), 256),
				Environment: truncateString(svc.Environment, 64),
				Tier:        truncateString(svc.Tier, 64),
				OwnerTeam:   truncateString(security.RedactText(svc.OwnerTeam), 128),
				RunbookURL:  truncateString(security.RedactText(svc.RunbookURL), 512),
			}
			serviceEnv = svc.Environment
			serviceIDs = []uuid.UUID{svc.ID}
		}
	}

	alerts, err := b.incidents.ListIncidentAlerts(ctx, orgID, incidentID, maxPackageAlerts)
	if err == nil {
		for _, a := range alerts {
			pkg.Alerts = append(pkg.Alerts, AlertSummary{
				AlertEventID:    a.AlertEventID.String(),
				Fingerprint:     truncateString(a.Fingerprint, 128),
				Status:          a.Status,
				Severity:        a.Severity,
				Title:           truncateString(security.RedactText(a.Title), 300),
				SourceTimestamp: a.SourceTimestamp.UTC().Format(time.RFC3339),
				Labels:          map[string]string{},
			})
		}
	}

	if b.correlations != nil {
		if findings, err := b.correlations.ListIncidentCorrelations(ctx, orgID, incidentID); err == nil {
			for i, f := range findings {
				if i >= maxPackageCorrelations {
					pkg.PackageTruncated = true
					break
				}
				pkg.Correlations = append(pkg.Correlations, CorrelationSummary{
					CorrelationType: truncateString(f.CorrelationType, 64),
					RuleName:        truncateString(f.RuleName, 128),
					Reason:          truncateString(security.RedactText(f.Reason), 1000),
					ConfidenceLabel: truncateString(f.ConfidenceLabel, 64),
					IsCausalProof:   false,
				})
			}
		}
	}

	if b.deployments != nil && len(serviceIDs) > 0 {
		winStart := inc.OpenedAt.Add(-deploymentLookback)
		winEnd := time.Now().UTC().Add(5 * time.Minute)
		if deps, err := b.deployments.ListInWindow(ctx, orgID, serviceIDs, serviceEnv, winStart, winEnd); err == nil {
			for i, d := range deps {
				if i >= maxPackageDeployments {
					pkg.PackageTruncated = true
					break
				}
				pkg.Deployments = append(pkg.Deployments, DeploymentSummary{
					DeploymentID: d.ID.String(),
					ChangeType:   truncateString(d.ChangeType, 64),
					Version:      truncateString(d.Version, 128),
					CommitSHA:    truncateString(d.CommitSHA, 128),
					Summary:      truncateString(security.RedactText(d.Summary), 512),
					DeployedAt:   d.DeployedAt.UTC().Format(time.RFC3339),
				})
			}
		}
	}

	if b.evidence != nil {
		if items, err := b.evidence.ListIncidentEvidence(ctx, orgID, incidentID); err == nil {
			for i, item := range items {
				if i >= maxPackageEvidence {
					pkg.PackageTruncated = true
					break
				}
				pkg.EvidenceItems = append(pkg.EvidenceItems, EvidenceItemSummary{
					EvidenceID:       item.EvidenceID,
					SourceType:       item.SourceType,
					QuerySummary:     truncateString(security.RedactText(item.QuerySummary), 1000),
					QueryWindowStart: item.QueryWindowStart.UTC().Format(time.RFC3339),
					QueryWindowEnd:   item.QueryWindowEnd.UTC().Format(time.RFC3339),
					SourceRef:        truncateString(security.RedactText(item.SourceRef), 1024),
					Status:           item.Status,
					Truncated:        item.Truncated,
					Payload:          redactAnyMap(item.Payload),
				})
			}
		}
	}

	if timeline, err := b.incidents.ListTimelineEvents(ctx, orgID, incidentID); err == nil {
		startIdx := 0
		if len(timeline) > maxPackageTimeline {
			startIdx = len(timeline) - maxPackageTimeline
			pkg.PackageTruncated = true
		}
		for _, ev := range timeline[startIdx:] {
			pkg.TimelineHighlights = append(pkg.TimelineHighlights, TimelineHighlight{
				EventType: truncateString(ev.EventType, 64),
				Summary:   truncateString(security.RedactText(ev.Summary), 1000),
				CreatedAt: ev.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
	}

	if err := enforcePayloadBudget(&pkg); err != nil {
		return EvidencePackage{}, err
	}
	return pkg, nil
}

func enforcePayloadBudget(pkg *EvidencePackage) error {
	raw, err := json.Marshal(pkg)
	if err != nil {
		return fmt.Errorf("marshal evidence package: %w", err)
	}
	if len(raw) <= maxPackageBytes {
		return nil
	}

	pkg.PackageTruncated = true
	for i := range pkg.EvidenceItems {
		if len(pkg.EvidenceItems[i].Payload) > 0 {
			pkg.EvidenceItems[i].Payload = map[string]any{"truncated_for_budget": true}
			pkg.EvidenceItems[i].Truncated = true
		}
		raw, err = json.Marshal(pkg)
		if err == nil && len(raw) <= maxPackageBytes {
			return nil
		}
	}

	for len(pkg.EvidenceItems) > 0 {
		pkg.EvidenceItems = pkg.EvidenceItems[:len(pkg.EvidenceItems)-1]
		raw, err = json.Marshal(pkg)
		if err == nil && len(raw) <= maxPackageBytes {
			return nil
		}
	}
	return nil
}

func redactAnyMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if security.IsSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactAnyValue(v)
	}
	return out
}

func redactAnyValue(v any) any {
	switch val := v.(type) {
	case string:
		return security.RedactText(val)
	case map[string]any:
		return redactAnyMap(val)
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = redactAnyValue(elem)
		}
		return out
	default:
		return val
	}
}

func truncateString(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
