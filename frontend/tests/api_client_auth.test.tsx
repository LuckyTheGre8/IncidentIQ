import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "../src/app/routes";
import { AuthProvider } from "../src/features/auth/AuthContext";
import { ApiClient, ApiError } from "../src/lib/api/client";

describe("ApiClient and authentication session flow", () => {
  beforeEach(() => {
    sessionStorage.clear();
  });

  it("attaches Authorization and X-Organization-ID headers and maps 401/403", async () => {
    const calls: Array<{ url: string; headers: Headers }> = [];
    let onUnauthorizedCalled = false;

    const mockFetch: typeof fetch = async (input, init) => {
      calls.push({
        url: String(input),
        headers: new Headers(init?.headers),
      });
      if (String(input).includes("forbidden")) {
        return new Response(
          JSON.stringify({
            error: { code: "forbidden", message: "insufficient role" },
          }),
          { status: 403 }
        );
      }
      if (String(input).includes("unauth")) {
        return new Response(
          JSON.stringify({
            error: { code: "unauthorized", message: "expired token" },
          }),
          { status: 401 }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    };

    const client = new ApiClient({
      getToken: () => "tok-abc",
      getOrganizationId: () => "org-123",
      onUnauthorized: () => {
        onUnauthorizedCalled = true;
      },
      fetchImpl: mockFetch,
    });

    await client.listIncidents();
    expect(calls[0].headers.get("Authorization")).toBe("Bearer tok-abc");
    expect(calls[0].headers.get("X-Organization-ID")).toBe("org-123");

    await expect(client.getIncident("forbidden")).rejects.toMatchObject({
      status: 403,
      isForbidden: true,
    } satisfies Partial<ApiError>);

    await expect(client.getIncident("unauth")).rejects.toMatchObject({
      status: 401,
      isUnauthorized: true,
    } satisfies Partial<ApiError>);
    expect(onUnauthorizedCalled).toBe(true);
  });

  it("validates login input, resolves /api/v1/me, and protects routes", async () => {
    const user = userEvent.setup();
    const mockFetch: typeof fetch = async (input) => {
      if (String(input).endsWith("/api/v1/me")) {
        return new Response(
          JSON.stringify({
            user: {
              user_id: "u-1",
              subject: "sub-1",
              email: "oncall@example.com",
              display_name: "On-Call Engineer",
              auth_method: "local_dev",
            },
            memberships: [
              {
                organization_id: "org-1",
                organization_slug: "acme",
                organization_name: "Acme SRE",
                role: "responder",
                status: "active",
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    };

    render(
      <MemoryRouter initialEntries={["/overview"]}>
        <AuthProvider fetchImpl={mockFetch}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(
      await screen.findByRole("heading", { name: /sign in to incidentiq/i })
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /sign in/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(
      /please enter a valid bearer token/i
    );

    await user.type(screen.getByLabelText(/bearer token/i), "dev-token-123");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: /overview/i })
      ).toBeInTheDocument();
    });
    expect(screen.getByText(/On-Call Engineer · responder/i)).toBeInTheDocument();
  });
});
