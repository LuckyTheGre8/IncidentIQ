import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "../src/app/routes";
import { StateNotice } from "../src/components/ui/StateNotice";
import { AuthProvider } from "../src/features/auth/AuthContext";

function buildSessionFetch(incidentsResponse: () => Response): typeof fetch {
  return async (input) => {
    const url = String(input);
    if (url.endsWith("/api/v1/me")) {
      return new Response(
        JSON.stringify({
          user: {
            user_id: "u-1",
            subject: "sub-1",
            email: "sre@example.com",
            display_name: "SRE Lead",
            auth_method: "local_dev",
          },
          memberships: [
            {
              organization_id: "org-1",
              organization_slug: "acme",
              organization_name: "Acme SRE",
              role: "admin",
              status: "active",
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/api/v1/incidents")) {
      return incidentsResponse();
    }
    return new Response(JSON.stringify({ items: [] }), { status: 200 });
  };
}

describe("Layout landmarks, keyboard accessibility, and operator components", () => {
  beforeEach(() => {
    sessionStorage.clear();
    sessionStorage.setItem("incidentiq.auth.token", "tok-123");
    sessionStorage.setItem("incidentiq.auth.org_id", "org-1");
  });

  it("renders skip link, landmarks, active nav aria-current, and supports keyboard tabbing", async () => {
    const user = userEvent.setup();
    const fetchImpl = buildSessionFetch(
      () =>
        new Response(
          JSON.stringify({
            items: [
              {
                id: "inc-1",
                organization_id: "org-1",
                incident_number: 12,
                title: "Checkout 5xx spike",
                description: "Elevated 502 responses",
                status: "open",
                severity: "critical",
                opened_at: "2026-01-01T00:00:00Z",
                created_at: "2026-01-01T00:00:00Z",
                updated_at: "2026-01-01T00:00:00Z",
              },
            ],
          }),
          { status: 200 }
        )
    );

    render(
      <MemoryRouter initialEntries={["/incidents"]}>
        <AuthProvider fetchImpl={fetchImpl}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    const skipLink = await screen.findByRole("link", {
      name: /skip to main content/i,
    });
    expect(skipLink).toHaveAttribute("href", "#main-content");
    expect(screen.getByRole("banner")).toBeInTheDocument();
    expect(
      screen.getByRole("navigation", { name: /primary navigation/i })
    ).toBeInTheDocument();
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content");

    const activeLink = screen.getByRole("link", { name: "Incidents" });
    expect(activeLink).toHaveAttribute("aria-current", "page");

    await waitFor(() => {
      expect(
        screen.getByRole("link", { name: /#12 · Checkout 5xx spike/i })
      ).toBeInTheDocument();
    });

    expect(screen.getByLabelText("Severity: Critical")).toBeInTheDocument();
    expect(screen.getByLabelText("Status: Open")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Incident" })).toBeInTheDocument();

    // Keyboard tab order reaches skip link first.
    await user.tab();
    expect(skipLink).toHaveFocus();
  });

  it("surfaces 403 permission errors and StateNotice variants accessibly", async () => {
    const fetchImpl = buildSessionFetch(
      () =>
        new Response(
          JSON.stringify({
            error: { code: "forbidden", message: "role cannot view incidents" },
          }),
          { status: 403 }
        )
    );

    render(
      <MemoryRouter initialEntries={["/incidents"]}>
        <AuthProvider fetchImpl={fetchImpl}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/permission denied/i);
    expect(alert).toHaveTextContent(/role cannot view incidents/i);

    render(
      <StateNotice
        variant="loading"
        title="Loading"
        message="Fetching data"
      />
    );
    expect(screen.getByRole("status")).toHaveTextContent("Fetching data");
  });
});
