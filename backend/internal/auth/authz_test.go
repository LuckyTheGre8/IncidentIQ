package auth_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/audit"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/auth"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/organizations"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/logging"
	"github.com/google/uuid"
)

type fakeUserStore struct {
	users       map[string]organizations.User
	memberships map[string]organizations.Membership
}

func (f *fakeUserStore) GetActiveUserByOIDCOrEmail(_ context.Context, subject, email string) (organizations.User, error) {
	if u, ok := f.users[subject]; ok {
		return u, nil
	}
	if u, ok := f.users[email]; ok {
		return u, nil
	}
	return organizations.User{}, database.ErrNotFound
}

func (f *fakeUserStore) ListActiveMembershipsByUser(_ context.Context, userID uuid.UUID) ([]organizations.MembershipSummary, error) {
	var out []organizations.MembershipSummary
	for _, m := range f.memberships {
		if m.UserID == userID && m.Status == "active" {
			out = append(out, organizations.MembershipSummary{
				OrganizationID: m.OrganizationID,
				Role:           m.Role,
				Status:         m.Status,
			})
		}
	}
	return out, nil
}

func (f *fakeUserStore) GetMembership(_ context.Context, orgID, userID uuid.UUID) (organizations.Membership, error) {
	key := orgID.String() + ":" + userID.String()
	m, ok := f.memberships[key]
	if !ok {
		return organizations.Membership{}, database.ErrNotFound
	}
	return m, nil
}

type fakeAuditRecorder struct {
	events []audit.AppendParams
}

func (f *fakeAuditRecorder) Append(_ context.Context, params audit.AppendParams) (audit.Event, error) {
	f.events = append(f.events, params)
	return audit.Event{ID: uuid.New()}, nil
}

func TestRolePermissionMatrix(t *testing.T) {
	if !auth.HasPermission(organizations.RoleViewer, auth.PermRead) {
		t.Fatal("viewer should have read")
	}
	if auth.HasPermission(organizations.RoleViewer, auth.PermIncidentsWrite) {
		t.Fatal("viewer must not have incidents:write")
	}
	if !auth.HasPermission(organizations.RoleResponder, auth.PermIncidentsWrite) {
		t.Fatal("responder should have incidents:write")
	}
	if auth.HasPermission(organizations.RoleResponder, auth.PermServicesWrite) {
		t.Fatal("responder must not have services:write")
	}
	if !auth.HasPermission(organizations.RoleAdmin, auth.PermServicesWrite) || !auth.HasPermission(organizations.RoleAdmin, auth.PermAuditRead) {
		t.Fatal("admin should have services:write and audit:read")
	}
	if auth.HasPermission(organizations.RoleAdmin, auth.PermOrgManage) {
		t.Fatal("admin must not have org:manage")
	}
	if !auth.HasPermission(organizations.RoleOwner, auth.PermOrgManage) {
		t.Fatal("owner should have org:manage")
	}
}

func TestRequireOrgPermissionEnforcement(t *testing.T) {
	orgA := uuid.New()
	orgB := uuid.New()
	userID := uuid.New()

	store := &fakeUserStore{
		memberships: map[string]organizations.Membership{
			orgA.String() + ":" + userID.String(): {
				OrganizationID: orgA,
				UserID:         userID,
				Role:           organizations.RoleResponder,
				Status:         "active",
			},
		},
	}
	aud := &fakeAuditRecorder{}
	logger := logging.New("info", "test", io.Discard)

	protected := httpserver.Chain(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tc, ok := auth.TenantFromContext(r.Context())
			if !ok || tc.OrganizationID != orgA {
				t.Fatalf("missing verified tenant context")
			}
			w.WriteHeader(http.StatusOK)
		}),
		auth.RequireOrgPermission(store, aud, auth.PermServicesWrite, logger),
	)

	// Responder denied services:write -> 403 + denied audit.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/services", nil)
	req.Header.Set(auth.HeaderOrganizationID, orgA.String())
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{UserID: userID}))
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for responder creating service, got %d", rec.Code)
	}

	// Non-member accessing orgB -> 403 + denied audit.
	reqCross := httptest.NewRequest(http.MethodPost, "/api/v1/services", nil)
	reqCross.Header.Set(auth.HeaderOrganizationID, orgB.String())
	reqCross = reqCross.WithContext(auth.WithPrincipal(reqCross.Context(), auth.Principal{UserID: userID}))
	recCross := httptest.NewRecorder()
	protected.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant orgB access, got %d", recCross.Code)
	}
	if len(aud.events) != 2 {
		t.Fatalf("expected 2 denied audit events, got %d", len(aud.events))
	}

	// Responder allowed incidents:write -> 200.
	incHandler := auth.RequireOrgPermission(store, aud, auth.PermIncidentsWrite, logger)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	)
	reqOK := httptest.NewRequest(http.MethodPost, "/api/v1/incidents", nil)
	reqOK = reqOK.WithContext(auth.WithPrincipal(reqOK.Context(), auth.Principal{UserID: userID}))
	recOK := httptest.NewRecorder()
	incHandler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for responder incidents:write, got %d", recOK.Code)
	}
}
