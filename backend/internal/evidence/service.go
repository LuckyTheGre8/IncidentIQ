package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/security"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	SourcePrometheus = "prometheus"
	SourceLoki       = "loki"
	SourceTempo      = "tempo"

	StatusOK          = "ok"
	StatusPartial     = "partial"
	StatusUnavailable = "unavailable"
)

// Config configures optional telemetry adapters and shared execution bounds.
type Config struct {
	PrometheusURL string
	LokiURL       string
	TempoURL      string
	GrafanaURL    string
	Bounds        QueryBounds
}

// EvidenceItem represents a persisted, redacted telemetry evidence snapshot with provenance.
type EvidenceItem struct {
	ID                uuid.UUID      `json:"id"`
	OrganizationID    uuid.UUID      `json:"organization_id"`
	IncidentID        uuid.UUID      `json:"incident_id"`
	ServiceID         *uuid.UUID     `json:"service_id,omitempty"`
	EvidenceID        string         `json:"evidence_id"`
	SourceType        string         `json:"source_type"`
	QuerySummary      string         `json:"query_summary"`
	QueryWindowStart  time.Time      `json:"query_window_start"`
	QueryWindowEnd    time.Time      `json:"query_window_end"`
	SourceRef         string         `json:"source_ref,omitempty"`
	Status            string         `json:"status"`
	Truncated         bool           `json:"truncated"`
	Payload           map[string]any `json:"payload"`
	RequestedByUserID *uuid.UUID     `json:"requested_by_user_id,omitempty"`
	RequestID         string         `json:"request_id,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// BackendStatus reports execution health for one telemetry adapter in a collection pass.
type BackendStatus struct {
	SourceType string `json:"source_type"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	ItemCount  int    `json:"item_count"`
	Truncated  bool   `json:"truncated"`
}

// CollectRequest specifies bounded parameters for collecting incident telemetry evidence.
type CollectRequest struct {
	ServiceID       *uuid.UUID
	Start           time.Time
	End             time.Time
	MetricTemplates []string
	TraceID         string
	LogSeverity     string
	Limit           int
}

// CollectResult aggregates evidence items alongside explicit partial-failure indicators.
type CollectResult struct {
	IncidentID  uuid.UUID                `json:"incident_id"`
	ServiceID   uuid.UUID                `json:"service_id"`
	ServiceSlug string                   `json:"service_slug"`
	Environment string                   `json:"environment"`
	Status      string                   `json:"status"`
	WindowStart time.Time                `json:"query_window_start"`
	WindowEnd   time.Time                `json:"query_window_end"`
	Backends    map[string]BackendStatus `json:"backends"`
	Items       []EvidenceItem           `json:"items"`
}

// Service orchestrates bounded read-only telemetry queries and persists evidence references.
type Service struct {
	pool       *pgxpool.Pool
	inc        *incidents.Repository
	svcs       *services.Repository
	audit      *audit.Repository
	profiles   *ProfileRepository
	prom       *PrometheusAdapter
	loki       *LokiAdapter
	tempo      *TempoAdapter
	grafanaURL string
	bounds     QueryBounds
	logger     *slog.Logger
}

// NewService constructs an evidence collection and persistence service.
func NewService(
	pool *pgxpool.Pool,
	incRepo *incidents.Repository,
	svcRepo *services.Repository,
	auditRepo *audit.Repository,
	cfg Config,
	logger *slog.Logger,
) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	normBounds := NormalizeBounds(cfg.Bounds)
	return &Service{
		pool:       pool,
		inc:        incRepo,
		svcs:       svcRepo,
		audit:      auditRepo,
		prom:       NewPrometheusAdapter(cfg.PrometheusURL, normBounds),
		loki:       NewLokiAdapter(cfg.LokiURL, normBounds),
		tempo:      NewTempoAdapter(cfg.TempoURL, cfg.GrafanaURL, normBounds),
		grafanaURL: cfg.GrafanaURL,
		bounds:     normBounds,
		logger:     logger,
	}
}

// SetProfileRepository attaches optional tenant-scoped telemetry connection profiles.
func (s *Service) SetProfileRepository(repo *ProfileRepository) {
	if s != nil {
		s.profiles = repo
	}
}

func (s *Service) resolveAdapters(ctx context.Context, orgID uuid.UUID) (*PrometheusAdapter, *LokiAdapter, *TempoAdapter) {
	promAdapter := s.prom
	lokiAdapter := s.loki
	tempoAdapter := s.tempo
	if s.profiles == nil {
		return promAdapter, lokiAdapter, tempoAdapter
	}
	resolved, err := s.profiles.ResolveDefaultProfiles(ctx, orgID)
	if err != nil || len(resolved) == 0 {
		return promAdapter, lokiAdapter, tempoAdapter
	}
	if p, ok := resolved[SourcePrometheus]; ok {
		b := NormalizeBounds(QueryBounds{
			Timeout:    time.Duration(p.Profile.TimeoutMs) * time.Millisecond,
			MaxRange:   s.bounds.MaxRange,
			MaxResults: p.Profile.MaxResults,
		})
		if ad := NewPrometheusAdapter(p.Profile.BaseURL, b); ad != nil {
			ad.client = NewProfileHTTPClient(p)
			promAdapter = ad
		}
	}
	if p, ok := resolved[SourceLoki]; ok {
		b := NormalizeBounds(QueryBounds{
			Timeout:    time.Duration(p.Profile.TimeoutMs) * time.Millisecond,
			MaxRange:   s.bounds.MaxRange,
			MaxResults: p.Profile.MaxResults,
		})
		if ad := NewLokiAdapter(p.Profile.BaseURL, b); ad != nil {
			ad.client = NewProfileHTTPClient(p)
			lokiAdapter = ad
		}
	}
	if p, ok := resolved[SourceTempo]; ok {
		b := NormalizeBounds(QueryBounds{
			Timeout:    time.Duration(p.Profile.TimeoutMs) * time.Millisecond,
			MaxRange:   s.bounds.MaxRange,
			MaxResults: p.Profile.MaxResults,
		})
		if ad := NewTempoAdapter(p.Profile.BaseURL, s.grafanaURL, b); ad != nil {
			ad.client = NewProfileHTTPClient(p)
			tempoAdapter = ad
		}
	}
	return promAdapter, lokiAdapter, tempoAdapter
}

// ListIncidentEvidence lists persisted evidence items strictly scoped to orgID and incidentID.
func (s *Service) ListIncidentEvidence(ctx context.Context, orgID, incidentID uuid.UUID) ([]EvidenceItem, error) {
	if s == nil || s.pool == nil || s.inc == nil {
		return nil, errors.New("evidence service unavailable")
	}
	if _, err := s.inc.GetIncidentByID(ctx, orgID, incidentID); err != nil {
		return nil, err
	}
	return s.queryPersistedItems(ctx, orgID, incidentID)
}

// CollectIncidentEvidence queries configured telemetry backends under strict tenant, service,
// window, and timeout bounds, persists bounded evidence items, and isolates backend failures.
func (s *Service) CollectIncidentEvidence(
	ctx context.Context,
	orgID, incidentID, actorUserID uuid.UUID,
	req CollectRequest,
	requestID string,
) (CollectResult, error) {
	if s == nil || s.pool == nil || s.inc == nil || s.svcs == nil {
		return CollectResult{}, errors.New("evidence service unavailable")
	}

	inc, err := s.inc.GetIncidentByID(ctx, orgID, incidentID)
	if err != nil {
		return CollectResult{}, err
	}

	svcID := inc.ServiceID
	if req.ServiceID != nil {
		svcID = req.ServiceID
	}
	if svcID == nil {
		return CollectResult{}, fmt.Errorf("%w: incident has no service_id and none was specified", ErrInvalidScope)
	}

	svc, err := s.svcs.GetServiceByID(ctx, orgID, *svcID)
	if err != nil {
		return CollectResult{}, err
	}

	winStart, winEnd, err := s.resolveAndValidateWindow(inc, req.Start, req.End)
	if err != nil {
		return CollectResult{}, err
	}

	templates := req.MetricTemplates
	if len(templates) == 0 {
		templates = []string{MetricErrorRate, MetricRequestRate, MetricLatencyP95}
	}
	if len(templates) > 5 {
		return CollectResult{}, fmt.Errorf("%w: too many metric templates (max 5)", ErrInvalidScope)
	}
	for _, tpl := range templates {
		if _, promErr := BuildPromQL(tpl, svc.Slug, svc.Environment); promErr != nil {
			return CollectResult{}, promErr
		}
	}

	traceID := ""
	if req.TraceID != "" {
		traceID, err = ValidateTraceID(req.TraceID)
		if err != nil {
			return CollectResult{}, err
		}
	}
	if req.LogSeverity != "" || traceID != "" {
		if _, logErr := BuildLogQL(LokiQueryOptions{
			ServiceSlug: svc.Slug,
			Environment: svc.Environment,
			TraceID:     traceID,
			Severity:    req.LogSeverity,
		}); logErr != nil {
			return CollectResult{}, logErr
		}
	}

	limit := req.Limit
	if limit <= 0 || limit > s.bounds.MaxResults {
		limit = s.bounds.MaxResults
	}

	type gatheredItem struct {
		evidenceID   string
		sourceType   string
		querySummary string
		sourceRef    string
		status       string
		truncated    bool
		payload      map[string]any
	}

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		gathered []gatheredItem
		backends = make(map[string]BackendStatus)
	)
	promAdapter, lokiAdapter, tempoAdapter := s.resolveAdapters(ctx, orgID)

	// 1. Prometheus queries
	wg.Add(1)
	go func() {
		defer wg.Done()
		if promAdapter == nil {
			mu.Lock()
			backends[SourcePrometheus] = BackendStatus{SourceType: SourcePrometheus, Status: StatusUnavailable, Message: "prometheus backend not configured"}
			mu.Unlock()
			return
		}
		var promItems []gatheredItem
		var promErrs []string
		anyTrunc := false
		for _, tpl := range templates {
			ev, qErr := promAdapter.QueryMetricRange(ctx, tpl, svc.Slug, svc.Environment, winStart, winEnd)
			if qErr != nil {
				promErrs = append(promErrs, security.RedactText(qErr.Error()))
				continue
			}
			if ev.Truncated {
				anyTrunc = true
			}
			promItems = append(promItems, gatheredItem{
				evidenceID:   ev.EvidenceID,
				sourceType:   SourcePrometheus,
				querySummary: ev.PromQL,
				sourceRef:    ev.SourceRef,
				status:       itemStatus(ev.Truncated),
				truncated:    ev.Truncated,
				payload: map[string]any{
					"template":     ev.Template,
					"service_slug": ev.ServiceSlug,
					"environment":  ev.Environment,
					"step_seconds": ev.StepSeconds,
					"series":       ev.Series,
				},
			})
		}

		st := BackendStatus{SourceType: SourcePrometheus, ItemCount: len(promItems), Truncated: anyTrunc}
		switch {
		case len(promErrs) == 0:
			st.Status = StatusOK
		case len(promItems) > 0:
			st.Status = StatusPartial
			st.Message = promErrs[0]
		default:
			st.Status = StatusUnavailable
			st.Message = promErrs[0]
		}
		mu.Lock()
		backends[SourcePrometheus] = st
		gathered = append(gathered, promItems...)
		mu.Unlock()
	}()

	// 2. Loki log excerpts
	wg.Add(1)
	go func() {
		defer wg.Done()
		if lokiAdapter == nil {
			mu.Lock()
			backends[SourceLoki] = BackendStatus{SourceType: SourceLoki, Status: StatusUnavailable, Message: "loki backend not configured"}
			mu.Unlock()
			return
		}
		ev, qErr := lokiAdapter.QueryLogs(ctx, LokiQueryOptions{
			ServiceSlug: svc.Slug,
			Environment: svc.Environment,
			TraceID:     traceID,
			Severity:    req.LogSeverity,
			Start:       winStart,
			End:         winEnd,
			Limit:       limit,
		})
		mu.Lock()
		defer mu.Unlock()
		if qErr != nil {
			backends[SourceLoki] = BackendStatus{SourceType: SourceLoki, Status: StatusUnavailable, Message: security.RedactText(qErr.Error())}
			return
		}
		backends[SourceLoki] = BackendStatus{SourceType: SourceLoki, Status: StatusOK, ItemCount: 1, Truncated: ev.Truncated}
		gathered = append(gathered, gatheredItem{
			evidenceID:   ev.EvidenceID,
			sourceType:   SourceLoki,
			querySummary: ev.LogQL,
			sourceRef:    ev.SourceRef,
			status:       itemStatus(ev.Truncated),
			truncated:    ev.Truncated,
			payload: map[string]any{
				"service_slug": ev.ServiceSlug,
				"environment":  ev.Environment,
				"entry_count":  len(ev.Entries),
				"entries":      ev.Entries,
			},
		})
	}()

	// 3. Tempo trace lookup/search
	wg.Add(1)
	go func() {
		defer wg.Done()
		if tempoAdapter == nil {
			mu.Lock()
			backends[SourceTempo] = BackendStatus{SourceType: SourceTempo, Status: StatusUnavailable, Message: "tempo backend not configured"}
			mu.Unlock()
			return
		}
		var items []gatheredItem
		var msgs []string
		anyTrunc := false

		if traceID != "" {
			det, qErr := tempoAdapter.GetTraceSummary(ctx, traceID)
			if qErr != nil {
				msgs = append(msgs, security.RedactText(qErr.Error()))
			} else {
				if det.Truncated {
					anyTrunc = true
				}
				items = append(items, gatheredItem{
					evidenceID:   det.EvidenceID,
					sourceType:   SourceTempo,
					querySummary: "trace:" + det.TraceID,
					sourceRef:    det.DeepLink,
					status:       itemStatus(det.Truncated),
					truncated:    det.Truncated,
					payload: map[string]any{
						"trace_id":         det.TraceID,
						"root_service":     det.RootService,
						"root_operation":   det.RootOperation,
						"span_count":       det.SpanCount,
						"error_span_count": det.ErrorSpanCount,
						"services":         det.Services,
						"deep_link":        det.DeepLink,
						"spans":            det.Spans,
					},
				})
			}
		} else {
			searchEv, sErr := tempoAdapter.SearchTraces(ctx, TraceSearchQuery{
				ServiceSlug: svc.Slug,
				Environment: svc.Environment,
				Start:       winStart,
				End:         winEnd,
				Limit:       limit,
			})
			if sErr != nil {
				msgs = append(msgs, security.RedactText(sErr.Error()))
			} else {
				if searchEv.Truncated {
					anyTrunc = true
				}
				items = append(items, gatheredItem{
					evidenceID:   searchEv.EvidenceID,
					sourceType:   SourceTempo,
					querySummary: searchEv.Query,
					sourceRef:    searchEv.SourceRef,
					status:       itemStatus(searchEv.Truncated),
					truncated:    searchEv.Truncated,
					payload: map[string]any{
						"service_slug": searchEv.ServiceSlug,
						"environment":  searchEv.Environment,
						"match_count":  len(searchEv.Matches),
						"matches":      searchEv.Matches,
					},
				})
				if len(searchEv.Matches) > 0 {
					if det, dErr := tempoAdapter.GetTraceSummary(ctx, searchEv.Matches[0].TraceID); dErr == nil {
						if det.Truncated {
							anyTrunc = true
						}
						items = append(items, gatheredItem{
							evidenceID:   det.EvidenceID,
							sourceType:   SourceTempo,
							querySummary: "trace:" + det.TraceID,
							sourceRef:    det.DeepLink,
							status:       itemStatus(det.Truncated),
							truncated:    det.Truncated,
							payload: map[string]any{
								"trace_id":         det.TraceID,
								"root_service":     det.RootService,
								"root_operation":   det.RootOperation,
								"span_count":       det.SpanCount,
								"error_span_count": det.ErrorSpanCount,
								"services":         det.Services,
								"deep_link":        det.DeepLink,
								"spans":            det.Spans,
							},
						})
					}
				}
			}
		}

		st := BackendStatus{SourceType: SourceTempo, ItemCount: len(items), Truncated: anyTrunc}
		switch {
		case len(msgs) == 0:
			st.Status = StatusOK
		case len(items) > 0:
			st.Status = StatusPartial
			st.Message = msgs[0]
		default:
			st.Status = StatusUnavailable
			st.Message = msgs[0]
		}
		mu.Lock()
		backends[SourceTempo] = st
		gathered = append(gathered, items...)
		mu.Unlock()
	}()

	wg.Wait()

	overallStatus := aggregateBackendStatus(backends)

	persisted := make([]EvidenceItem, 0, len(gathered))
	err = database.WithTx(ctx, s.pool, func(tx pgx.Tx) error {
		for _, g := range gathered {
			item, upErr := upsertEvidenceItemTx(ctx, tx, orgID, inc.ID, svc.ID, actorUserID, winStart, winEnd, requestID, g.evidenceID, g.sourceType, g.querySummary, g.sourceRef, g.status, g.truncated, g.payload)
			if upErr != nil {
				return upErr
			}
			persisted = append(persisted, item)
		}
		if s.audit != nil {
			if _, auditErr := s.audit.AppendTx(ctx, tx, audit.AppendParams{
				OrganizationID: orgID,
				ActorUserID:    &actorUserID,
				ActorType:      "user",
				Action:         "evidence.collected",
				ResourceType:   "incident",
				ResourceID:     inc.ID.String(),
				Outcome:        "success",
				RequestID:      requestID,
				Metadata: map[string]any{
					"status":     overallStatus,
					"service_id": svc.ID.String(),
					"item_count": len(persisted),
				},
			}); auditErr != nil {
				return auditErr
			}
		}
		return nil
	})
	if err != nil {
		return CollectResult{}, err
	}

	return CollectResult{
		IncidentID:  inc.ID,
		ServiceID:   svc.ID,
		ServiceSlug: svc.Slug,
		Environment: svc.Environment,
		Status:      overallStatus,
		WindowStart: winStart,
		WindowEnd:   winEnd,
		Backends:    backends,
		Items:       persisted,
	}, nil
}

func (s *Service) resolveAndValidateWindow(inc incidents.Incident, start, end time.Time) (time.Time, time.Time, error) {
	if start.IsZero() && end.IsZero() {
		opened := inc.OpenedAt.UTC()
		if opened.IsZero() {
			opened = time.Now().UTC()
		}
		winStart := opened.Add(-30 * time.Minute)
		winEnd := opened.Add(15 * time.Minute)
		return ValidateWindow(winStart, winEnd, s.bounds.MaxRange)
	}
	return ValidateWindow(start, end, s.bounds.MaxRange)
}

func itemStatus(truncated bool) string {
	if truncated {
		return StatusPartial
	}
	return StatusOK
}

func aggregateBackendStatus(backends map[string]BackendStatus) string {
	okCount := 0
	partialCount := 0
	unavailCount := 0
	for _, b := range backends {
		switch b.Status {
		case StatusOK:
			okCount++
		case StatusPartial:
			partialCount++
		default:
			unavailCount++
		}
	}
	if okCount > 0 && unavailCount == 0 && partialCount == 0 {
		return StatusOK
	}
	if okCount > 0 || partialCount > 0 {
		return StatusPartial
	}
	return StatusUnavailable
}

func upsertEvidenceItemTx(
	ctx context.Context,
	tx pgx.Tx,
	orgID, incidentID, serviceID, actorUserID uuid.UUID,
	winStart, winEnd time.Time,
	requestID, evidenceID, sourceType, querySummary, sourceRef, status string,
	truncated bool,
	payload map[string]any,
) (EvidenceItem, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return EvidenceItem{}, fmt.Errorf("marshal evidence payload: %w", err)
	}

	row := tx.QueryRow(ctx, `
		INSERT INTO evidence_items (
			id, organization_id, incident_id, service_id, evidence_id, source_type,
			query_summary, query_window_start, query_window_end, source_ref, status,
			truncated, payload, requested_by_user_id, request_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (organization_id, incident_id, evidence_id)
		DO UPDATE SET
			query_summary = EXCLUDED.query_summary,
			query_window_start = EXCLUDED.query_window_start,
			query_window_end = EXCLUDED.query_window_end,
			source_ref = EXCLUDED.source_ref,
			status = EXCLUDED.status,
			truncated = EXCLUDED.truncated,
			payload = EXCLUDED.payload,
			requested_by_user_id = EXCLUDED.requested_by_user_id,
			request_id = EXCLUDED.request_id,
			updated_at = NOW()
		RETURNING id, organization_id, incident_id, service_id, evidence_id, source_type,
		          query_summary, query_window_start, query_window_end, source_ref, status,
		          truncated, payload, requested_by_user_id, request_id, created_at, updated_at
	`, uuid.New(), orgID, incidentID, serviceID, evidenceID, sourceType,
		querySummary, winStart.UTC(), winEnd.UTC(), sourceRef, status, truncated,
		payloadJSON, actorUserID, requestID)
	item, err := scanEvidenceRow(row)
	if err != nil {
		return EvidenceItem{}, database.MapPgError("upsert evidence item", err)
	}
	return item, nil
}

func (s *Service) queryPersistedItems(ctx context.Context, orgID, incidentID uuid.UUID) ([]EvidenceItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, organization_id, incident_id, service_id, evidence_id, source_type,
		       query_summary, query_window_start, query_window_end, source_ref, status,
		       truncated, payload, requested_by_user_id, request_id, created_at, updated_at
		FROM evidence_items
		WHERE organization_id = $1 AND incident_id = $2
		ORDER BY created_at ASC
	`, orgID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list evidence items: %w", err)
	}
	defer rows.Close()

	var out []EvidenceItem
	for rows.Next() {
		item, scanErr := scanEvidenceRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan evidence item: %w", scanErr)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanEvidenceRow(row pgx.Row) (EvidenceItem, error) {
	var item EvidenceItem
	var rawPayload []byte
	if err := row.Scan(
		&item.ID, &item.OrganizationID, &item.IncidentID, &item.ServiceID, &item.EvidenceID, &item.SourceType,
		&item.QuerySummary, &item.QueryWindowStart, &item.QueryWindowEnd, &item.SourceRef, &item.Status,
		&item.Truncated, &rawPayload, &item.RequestedByUserID, &item.RequestID, &item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return EvidenceItem{}, err
	}
	if err := json.Unmarshal(rawPayload, &item.Payload); err != nil {
		return EvidenceItem{}, fmt.Errorf("unmarshal evidence payload: %w", err)
	}
	return item, nil
}
