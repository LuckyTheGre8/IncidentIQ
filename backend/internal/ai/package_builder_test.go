package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnforcePayloadBudgetBoundsLargePackages(t *testing.T) {
	bigText := strings.Repeat("error line ", 3000)
	items := make([]EvidenceItemSummary, 0, 12)
	for i := 0; i < 12; i++ {
		items = append(items, EvidenceItemSummary{
			EvidenceID:       "ev-big",
			SourceType:       "loki",
			QuerySummary:     "logs",
			QueryWindowStart: "2026-01-01T00:00:00Z",
			QueryWindowEnd:   "2026-01-01T00:05:00Z",
			Status:           "ok",
			Payload:          map[string]any{"logs": bigText},
		})
	}
	pkg := EvidencePackage{
		SchemaVersion:      "v1",
		OrganizationID:     "org-1",
		IncidentID:         "inc-1",
		IncidentNumber:     1,
		Title:              "Large package",
		Severity:           "high",
		Status:             "open",
		OpenedAt:           "2026-01-01T00:00:00Z",
		Alerts:             []AlertSummary{},
		Correlations:       []CorrelationSummary{},
		Deployments:        []DeploymentSummary{},
		EvidenceItems:      items,
		TimelineHighlights: []TimelineHighlight{},
	}

	if err := enforcePayloadBudget(&pkg); err != nil {
		t.Fatalf("enforcePayloadBudget failed: %v", err)
	}
	if !pkg.PackageTruncated {
		t.Fatalf("expected PackageTruncated=true when package exceeded 240 KiB")
	}
	raw, err := json.Marshal(pkg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(raw) > maxPackageBytes {
		t.Fatalf("expected bounded payload <= %d bytes, got %d", maxPackageBytes, len(raw))
	}
}

func TestRedactAnyMapMasksSecretsRecursively(t *testing.T) {
	in := map[string]any{
		"api_key": "super-secret-value",
		"nested": map[string]any{
			"token": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
			"note":  "Authorization: Bearer abc123secret",
		},
	}
	out := redactAnyMap(in)
	if out["api_key"] != "[REDACTED]" {
		t.Fatalf("expected api_key redacted, got %v", out["api_key"])
	}
	nested := out["nested"].(map[string]any)
	if nested["token"] != "[REDACTED]" {
		t.Fatalf("expected nested token redacted, got %v", nested["token"])
	}
	if strings.Contains(nested["note"].(string), "abc123secret") {
		t.Fatalf("expected bearer token in text redacted, got %v", nested["note"])
	}
}

func TestClientInvestigateMapsSuccessAndFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Mode") {
		case "503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "502":
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"schema_version":"v1",
				"advisory_only":true,
				"provider":"mock",
				"model":"mock-v1",
				"prompt_version":"v1",
				"summary":"High error rate observed.",
				"hypotheses":[{"rank":1,"title":"Regression","explanation":"Details","confidence_band":"medium","supporting_evidence_ids":["ev-1"],"contradicting_evidence_ids":[]}],
				"confidence_band":"medium",
				"uncertainty_explanation":"Advisory only."
			}`))
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, 5*time.Second)
	pkg := EvidencePackage{
		SchemaVersion:      "v1",
		OrganizationID:     "org-1",
		IncidentID:         "inc-1",
		IncidentNumber:     1,
		Title:              "Test",
		Severity:           "high",
		Status:             "open",
		OpenedAt:           "2026-01-01T00:00:00Z",
		Alerts:             []AlertSummary{},
		Correlations:       []CorrelationSummary{},
		Deployments:        []DeploymentSummary{},
		EvidenceItems:      []EvidenceItemSummary{},
		TimelineHighlights: []TimelineHighlight{},
	}

	report, err := client.Investigate(context.Background(), pkg)
	if err != nil {
		t.Fatalf("Investigate failed: %v", err)
	}
	if !report.AdvisoryOnly || report.Provider != "mock" {
		t.Fatalf("unexpected report: %+v", report)
	}

	unavailClient := NewClient("", 5*time.Second)
	_, err = unavailClient.Investigate(context.Background(), pkg)
	if !errors.Is(err, ErrAIUnavailable) {
		t.Fatalf("expected ErrAIUnavailable for empty baseURL, got %v", err)
	}
}
