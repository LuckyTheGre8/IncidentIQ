//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/app"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/incidents"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/jobs"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/notifications"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/config"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/health"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
)

func TestNotificationsRetriesDuplicateDeliveryAndSecretHandling(t *testing.T) {
	pool := openMigratedTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	orgsRepo := organizations.NewRepository(pool)
	svcRepo := services.NewRepository(pool)
	incRepo := incidents.NewRepository(pool)
	jobsRepo := jobs.NewRepository(pool)
	auditRepo := audit.NewRepository(pool)
	logger := logging.New("info", "test", io.Discard)

	orgA, _ := orgsRepo.CreateOrganization(ctx, "notif-org-a", "Notif Org A")
	adminA, _ := orgsRepo.CreateUser(ctx, "notif-admin@example.com", "Notif Admin", nil)
	respA, _ := orgsRepo.CreateUser(ctx, "notif-resp@example.com", "Notif Responder", nil)
	viewA, _ := orgsRepo.CreateUser(ctx, "notif-view@example.com", "Notif Viewer", nil)
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, adminA.ID, organizations.RoleAdmin, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, respA.ID, organizations.RoleResponder, "active")
	_, _ = orgsRepo.AddMembership(ctx, orgA.ID, viewA.ID, organizations.RoleViewer, "active")

	svcA, err := svcRepo.CreateService(ctx, orgA.ID, services.CreateServiceParams{
		Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical",
	})
	if err != nil {
		t.Fatalf("create svcA: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	incA, err := incRepo.CreateIncidentTx(ctx, tx, orgA.ID, incidents.CreateIncidentParams{
		ServiceID:   &svcA.ID,
		Title:       "Checkout outage Bearer secret_leak_check",
		Description: "5xx surge",
		Severity:    incidents.SeverityCritical,
		OpenedAt:    time.Now().UTC(),
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("create incA: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit incA: %v", err)
	}

	var failWebhook atomic.Bool
	failWebhook.Store(true)
	var deliveredBody atomic.Value
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if failWebhook.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		deliveredBody.Store(string(raw))
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	const notifSecretKey = "integration-notification-secret-key-32c"
	cfg, err := config.LoadFromEnv(func(k string) string {
		switch k {
		case "INCIDENTIQ_ENV":
			return config.EnvDevelopment
		case "LOCAL_DEV_AUTH_ENABLED":
			return "true"
		case "LOCAL_DEV_AUTH_SECRET":
			return "integration-test-local-dev-secret-32chars"
		case "WEBHOOK_SHARED_SECRET":
			return "integration-webhook-secret-32chars"
		case "NOTIFICATION_SECRET_KEY":
			return notifSecretKey
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	authn, _ := auth.NewAuthenticatorFromConfig(ctx, cfg, nil)
	devAuth := authn.(*auth.LocalDevAuthenticator)

	srv := httptest.NewServer(app.NewHandler(app.Dependencies{
		Config: cfg, Logger: logger, Health: health.NewRegistry(nil), Pool: pool, Authenticator: authn,
	}))
	defer srv.Close()
	client := srv.Client()

	tokAdmin, _ := devAuth.IssueToken("sub-n-admin", "notif-admin@example.com", "Notif Admin", time.Hour)
	tokResp, _ := devAuth.IssueToken("sub-n-resp", "notif-resp@example.com", "Notif Responder", time.Hour)
	tokView, _ := devAuth.IssueToken("sub-n-view", "notif-view@example.com", "Notif Viewer", time.Hour)

	destURL := srv.URL + "/api/v1/notifications/destinations"
	secretWebhook := slackSrv.URL + "/services/T999/B999/SECRET_WEBHOOK_TOKEN"

	// 1. RBAC: responder & viewer blocked from creating destinations
	if r := doAuthRequest(t, client, http.MethodPost, destURL, tokResp, orgA.ID.String(), map[string]any{
		"name": "ops", "channel": "slack_webhook", "secret": secretWebhook,
	}); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("responder POST /notifications/destinations expected 403, got %d", r.StatusCode)
	}
	if r := doAuthRequest(t, client, http.MethodGet, destURL, tokView, orgA.ID.String(), nil); r.StatusCode != http.StatusForbidden {
		_ = r.Body.Close()
		t.Fatalf("viewer GET /notifications/destinations expected 403, got %d", r.StatusCode)
	}

	// 2. Admin creates Slack destination; raw secret never returned in HTTP response
	createResp := doAuthRequest(t, client, http.MethodPost, destURL, tokAdmin, orgA.ID.String(), map[string]any{
		"name":          "ops-slack",
		"channel":       "slack_webhook",
		"target_config": map[string]string{"channel": "#incidents"},
		"secret":        secretWebhook,
	})
	createBytes, _ := io.ReadAll(createResp.Body)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating destination, got %d: %s", createResp.StatusCode, string(createBytes))
	}
	if strings.Contains(string(createBytes), "SECRET_WEBHOOK_TOKEN") {
		t.Fatalf("HTTP response exposed destination secret: %s", string(createBytes))
	}
	var dest notifications.Destination
	if err := json.Unmarshal(createBytes, &dest); err != nil {
		t.Fatalf("decode destination: %v", err)
	}

	// 3. Duplicate delivery tolerance
	notifyURL := srv.URL + "/api/v1/incidents/" + incA.ID.String() + "/notify"
	first := doAuthRequest(t, client, http.MethodPost, notifyURL, tokResp, orgA.ID.String(), map[string]any{
		"destination_id": dest.ID.String(),
		"dedup_key":      "dedup-notify-1",
	})
	firstBytes, _ := io.ReadAll(first.Body)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusAccepted {
		t.Fatalf("first notify expected 202, got %d: %s", first.StatusCode, string(firstBytes))
	}
	dup := doAuthRequest(t, client, http.MethodPost, notifyURL, tokResp, orgA.ID.String(), map[string]any{
		"destination_id": dest.ID.String(),
		"dedup_key":      "dedup-notify-1",
	})
	dupBytes, _ := io.ReadAll(dup.Body)
	_ = dup.Body.Close()
	if dup.StatusCode != http.StatusOK {
		t.Fatalf("duplicate notify expected 200 idempotent replay, got %d: %s", dup.StatusCode, string(dupBytes))
	}
	var d1, d2 notifications.Delivery
	_ = json.Unmarshal(firstBytes, &d1)
	_ = json.Unmarshal(dupBytes, &d2)
	if d1.ID != d2.ID {
		t.Fatalf("expected identical delivery ID for duplicate dedup_key, got %s vs %s", d1.ID, d2.ID)
	}

	// 4. Bounded retries + dead-letter visibility when webhook returns 503
	secretBox, _ := notifications.NewSecretBox(notifSecretKey)
	notifRepo := notifications.NewRepository(pool, secretBox)
	dispatcher := notifications.NewDispatcher(
		pool, notifRepo, incRepo, jobsRepo, auditRepo, logger,
		notifications.NewSlackAdapter(2*time.Second),
	)
	worker := jobs.NewWorker(jobsRepo, jobs.WorkerConfig{
		WorkerID:       "notif-test-worker",
		BatchSize:      10,
		PollInterval:   20 * time.Millisecond,
		LeaseDuration:  5 * time.Second,
		JobTimeout:     5 * time.Second,
		RetryBaseDelay: 20 * time.Millisecond,
		RetryMaxDelay:  40 * time.Millisecond,
		RetryJitter:    0,
	}, logger)
	worker.RegisterHandler(notifications.JobTypeDeliverNotification, dispatcher.ProcessJob)
	worker.SetDeadLetterHook(dispatcher.HandleDeadLetter)

	for i := 0; i < 6; i++ {
		_, err := worker.ProcessOnce(ctx)
		if err != nil {
			t.Fatalf("worker ProcessOnce: %v", err)
		}
		_, err = pool.Exec(ctx, `UPDATE jobs SET run_after = NOW() - INTERVAL '1 second' WHERE organization_id = $1 AND status = 'pending'`, orgA.ID)
		if err != nil {
			t.Fatalf("advance job run_after: %v", err)
		}
	}

	listDelivResp := doAuthRequest(t, client, http.MethodGet, srv.URL+"/api/v1/notifications/deliveries?incident_id="+incA.ID.String(), tokView, orgA.ID.String(), nil)
	delivBytes, _ := io.ReadAll(listDelivResp.Body)
	_ = listDelivResp.Body.Close()
	if listDelivResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /notifications/deliveries expected 200, got %d", listDelivResp.StatusCode)
	}
	var delivList struct {
		Items []notifications.Delivery `json:"items"`
	}
	_ = json.Unmarshal(delivBytes, &delivList)
	if len(delivList.Items) != 1 || delivList.Items[0].Status != notifications.DeliveryDeadLetter {
		t.Fatalf("expected 1 dead_letter delivery after retries exhausted, got %+v", delivList.Items)
	}
	if delivList.Items[0].LastError == "" || strings.Contains(delivList.Items[0].LastError, "SECRET_WEBHOOK_TOKEN") {
		t.Fatalf("expected non-empty redacted last_error, got %q", delivList.Items[0].LastError)
	}

	// 5. Recovery replay succeeds once webhook recovers
	failWebhook.Store(false)
	replayResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/notifications/deliveries/"+d1.ID.String()+"/retry", tokAdmin, orgA.ID.String(), nil)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusAccepted {
		t.Fatalf("retry expected 202, got %d", replayResp.StatusCode)
	}
	if _, err := worker.ProcessOnce(ctx); err != nil {
		t.Fatalf("worker replay ProcessOnce: %v", err)
	}
	finalDeliv, err := notifRepo.GetDelivery(ctx, orgA.ID, d1.ID)
	if err != nil || finalDeliv.Status != notifications.DeliverySent {
		t.Fatalf("expected sent status after replay, got status=%q err=%v", finalDeliv.Status, err)
	}
	sentRaw, _ := deliveredBody.Load().(string)
	if !strings.Contains(sentRaw, "#1") || strings.Contains(sentRaw, "secret_leak_check") {
		t.Fatalf("unexpected slack webhook payload delivered: %s", sentRaw)
	}

	// 6. Escalation policies & notification preferences
	escResp := doAuthRequest(t, client, http.MethodPost, srv.URL+"/api/v1/escalations", tokAdmin, orgA.ID.String(), map[string]any{
		"name":           "critical-page",
		"min_severity":   "high",
		"delay_minutes":  0,
		"destination_id": dest.ID.String(),
	})
	_ = escResp.Body.Close()
	if escResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /escalations expected 201, got %d", escResp.StatusCode)
	}
	escDeliveries, err := dispatcher.EvaluateEscalationsForIncident(ctx, orgA.ID, incA.ID, svcA.Slug)
	if err != nil || len(escDeliveries) != 1 {
		t.Fatalf("expected 1 escalation delivery, got len=%d err=%v", len(escDeliveries), err)
	}

	prefResp := doAuthRequest(t, client, http.MethodPut, srv.URL+"/api/v1/notifications/preferences", tokResp, orgA.ID.String(), map[string]any{
		"event_type": notifications.EventIncidentOpened,
		"channel":    notifications.ChannelSlackWebhook,
		"enabled":    true,
	})
	_ = prefResp.Body.Close()
	if prefResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /notifications/preferences expected 200, got %d", prefResp.StatusCode)
	}
}
