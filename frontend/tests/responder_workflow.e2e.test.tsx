import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "../src/app/routes";
import { AuthProvider } from "../src/features/auth/AuthContext";
import type {
  Incident,
  Investigation,
  Postmortem,
  Role,
  TimelineEvent,
} from "../src/lib/api/types";

function createControlledBackendFetch(role: Role): typeof fetch {
  let incident: Incident = {
    id: "inc-42",
    organization_id: "org-1",
    service_id: "svc-checkout",
    incident_number: 42,
    title: "Checkout 5xx spike",
    description: "502 responses observed on /checkout",
    status: "open",
    severity: "critical",
    opened_at: "2026-01-01T00:00:00Z",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  };

  const timeline: TimelineEvent[] = [
    {
      id: "tl-1",
      organization_id: "org-1",
      incident_id: "inc-42",
      actor_type: "system",
      event_type: "incident_opened",
      summary: "Opened from alert CheckoutHigh5xxRate",
      created_at: "2026-01-01T00:00:00Z",
    },
  ];
  const investigations: Investigation[] = [];
  const postmortems: Postmortem[] = [];

  return async (input, init) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();

    if (url.endsWith("/api/v1/me")) {
      return new Response(
        JSON.stringify({
          user: {
            user_id: "u-1",
            subject: "sub-1",
            email: "sre@example.com",
            display_name: "On-Call SRE",
            auth_method: "local_dev",
          },
          memberships: [
            {
              organization_id: "org-1",
              organization_slug: "acme",
              organization_name: "Acme SRE",
              role,
              status: "active",
            },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/services")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "svc-checkout",
              organization_id: "org-1",
              slug: "checkout-api",
              name: "Checkout API",
              environment: "demo",
              tier: "critical",
              owner_team: "payments",
              runbook_url: "https://runbooks.example.com/checkout",
              tags: {},
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
            },
            {
              id: "svc-orders",
              organization_id: "org-1",
              slug: "orders-service",
              name: "Orders Service",
              environment: "demo",
              tier: "high",
              owner_team: "orders",
              runbook_url: "",
              tags: {},
              created_at: "2026-01-01T00:00:00Z",
              updated_at: "2026-01-01T00:00:00Z",
            },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/alerts")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "ae-1",
              organization_id: "org-1",
              fingerprint: "fp-42",
              status: "firing",
              severity: "critical",
              title: "CheckoutHigh5xxRate",
              source_timestamp: "2026-01-01T00:00:00Z",
              created_at: "2026-01-01T00:00:00Z",
            },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/deployments")) {
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents")) {
      return new Response(JSON.stringify({ items: [incident] }), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42") && method === "GET") {
      return new Response(
        JSON.stringify({
          incident,
          alerts: [
            {
              alert_event_id: "ae-1",
              fingerprint: "fp-42",
              status: "firing",
              severity: "critical",
              title: "CheckoutHigh5xxRate",
              source_timestamp: "2026-01-01T00:00:00Z",
              linked_at: "2026-01-01T00:00:00Z",
            },
          ],
          correlations: [
            {
              id: "corr-1",
              correlation_type: "deployment_proximity",
              rule_name: "recent_deploy_24h",
              reason: "Deployment v2.1.0 occurred 8m before incident.",
              confidence_label: "correlated_heuristic",
              is_causal_proof: false,
            },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/incidents/inc-42/acknowledge") && method === "POST") {
      incident = { ...incident, status: "acknowledged" };
      timeline.push({
        id: "tl-ack",
        organization_id: "org-1",
        incident_id: "inc-42",
        actor_type: "user",
        event_type: "status_changed",
        summary: "Incident acknowledged by On-Call SRE",
        created_at: "2026-01-01T00:02:00Z",
      });
      return new Response(JSON.stringify(incident), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42/timeline")) {
      return new Response(JSON.stringify({ items: timeline }), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42/evidence")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "ev-row-1",
              organization_id: "org-1",
              incident_id: "inc-42",
              evidence_id: "ev-prom-42",
              source_type: "prometheus",
              query_summary: "http_5xx_rate",
              query_window_start: "2026-01-01T00:00:00Z",
              query_window_end: "2026-01-01T00:05:00Z",
              status: "ok",
              truncated: false,
              payload: { rate: 0.21 },
              created_at: "2026-01-01T00:01:00Z",
            },
            {
              id: "ev-row-2",
              organization_id: "org-1",
              incident_id: "inc-42",
              evidence_id: "ev-tempo-42",
              source_type: "tempo",
              query_summary: "trace search",
              query_window_start: "2026-01-01T00:00:00Z",
              query_window_end: "2026-01-01T00:05:00Z",
              status: "unavailable",
              truncated: false,
              payload: {},
              created_at: "2026-01-01T00:01:00Z",
            },
          ],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/incidents/inc-42/investigations") && method === "GET") {
      return new Response(JSON.stringify({ items: investigations }), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42/investigations") && method === "POST") {
      const created: Investigation = {
        id: "inv-1",
        organization_id: "org-1",
        incident_id: "inc-42",
        status: "completed",
        advisory_only: true,
        confidence_band: "medium",
        evidence_count: 2,
        package_truncated: false,
        created_at: "2026-01-01T00:03:00Z",
        report: {
          schema_version: "v1",
          advisory_only: true,
          provider: "mock",
          model: "mock-deterministic-v1",
          prompt_version: "v1",
          summary: "Checkout API 5xx surge observed in Prometheus.",
          confidence_band: "medium",
          uncertainty_explanation: "Tempo traces were unavailable; human verification required.",
          hypotheses: [
            {
              rank: 1,
              title: "Recent deployment degraded checkout-api",
              explanation: "5xx rate elevated after deploy.",
              confidence_band: "medium",
              evidence_status: "grounded",
              supporting_evidence_ids: ["ev-prom-42"],
              contradicting_evidence_ids: [],
            },
            {
              rank: 2,
              title: "Downstream dependency saturation",
              explanation: "No trace evidence attached.",
              confidence_band: "low",
              evidence_status: "unsupported",
              supporting_evidence_ids: [],
              contradicting_evidence_ids: [],
            },
          ],
          recommended_verification_steps: ["Inspect checkout-api error logs."],
          missing_evidence: ["Tempo trace search unavailable."],
        },
      };
      investigations.unshift(created);
      return new Response(JSON.stringify(created), { status: 201 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42/postmortems") && method === "GET") {
      return new Response(JSON.stringify({ items: postmortems }), { status: 200 });
    }

    if (url.endsWith("/api/v1/incidents/inc-42/postmortems/draft") && method === "POST") {
      const draft: Postmortem = {
        id: "pm-1",
        organization_id: "org-1",
        incident_id: "inc-42",
        status: "draft",
        advisory_only: true,
        human_review_required: true,
        title: "Checkout 5xx spike",
        impact_summary: "Checkout API experienced elevated 5xx responses.",
        confirmed_facts: ["Incident #42 opened with severity critical."],
        timeline_summary: ["incident_opened"],
        hypotheses_and_uncertainty: ["Hypothesis #1 [grounded]: Recent deployment degraded checkout-api"],
        action_items: ["[Human Review] Verify rollback criteria."],
        missing_evidence: ["Tempo unavailable."],
        limitations: ["Human review required."],
        markdown_draft: "# Postmortem Draft",
        created_at: "2026-01-01T00:04:00Z",
      };
      postmortems.unshift(draft);
      return new Response(JSON.stringify(draft), { status: 201 });
    }

    if (url.endsWith("/api/v1/topology")) {
      return new Response(
        JSON.stringify({
          nodes: [
            {
              service_id: "svc-checkout",
              slug: "checkout-api",
              name: "Checkout API",
              environment: "demo",
              tier: "critical",
            },
            {
              service_id: "svc-orders",
              slug: "orders-service",
              name: "Orders Service",
              environment: "demo",
              tier: "high",
            },
          ],
          edges: [
            {
              id: "edge-1",
              source_service_id: "svc-checkout",
              source_slug: "checkout-api",
              target_service_id: "svc-orders",
              target_slug: "orders-service",
              environment: "demo",
              provenance: "declared",
            },
          ],
        }),
        { status: 200 }
      );
    }

    return new Response(JSON.stringify({ items: [] }), { status: 200 });
  };
}

describe("Responder end-to-end incident investigation workflow", () => {
  beforeEach(() => {
    sessionStorage.clear();
    sessionStorage.setItem("incidentiq.auth.token", "dev-token");
    sessionStorage.setItem("incidentiq.auth.org_id", "org-1");
  });

  it("navigates overview -> incident detail -> evidence -> AI investigation -> postmortem -> topology", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter initialEntries={["/overview"]}>
        <AuthProvider fetchImpl={createControlledBackendFetch("responder")}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    // 1. Overview shows degraded service and active incident
    expect(await screen.findByText("Checkout API")).toBeInTheDocument();
    expect(screen.getByText("1 Active")).toBeInTheDocument();

    await user.click(screen.getAllByRole("link", { name: /#42 · Checkout 5xx spike/i })[0]);

    // 2. Incident Detail shows alerts, correlation disclaimer, and partial/unavailable telemetry
    expect(await screen.findByText("CheckoutHigh5xxRate")).toBeInTheDocument();
    expect(screen.getByText(/Deployment v2\.1\.0 occurred 8m before incident/i)).toBeInTheDocument();
    expect(screen.getByText(/some telemetry backends reported partial, truncated, or unavailable/i)).toBeInTheDocument();
    expect(screen.getByLabelText("Evidence status: OK")).toBeInTheDocument();
    expect(screen.getByLabelText("Evidence status: Unavailable")).toBeInTheDocument();

    // 3. Acknowledge incident
    await user.click(screen.getByRole("button", { name: "Acknowledge" }));
    await waitFor(() => {
      expect(screen.getByLabelText("Status: Acknowledged")).toBeInTheDocument();
    });
    expect(screen.getByText("Incident acknowledged by On-Call SRE")).toBeInTheDocument();

    // 4. Run AI Investigation and inspect grounded vs unsupported hypotheses
    await user.click(screen.getByRole("button", { name: "Run AI Investigation" }));
    expect(await screen.findByText(/Checkout API 5xx surge observed in Prometheus/i)).toBeInTheDocument();
    expect(screen.getByText(/Tempo traces were unavailable/i)).toBeInTheDocument();
    expect(screen.getByText("grounded")).toBeInTheDocument();
    expect(screen.getByText("unsupported")).toBeInTheDocument();
    expect(screen.getByText(/Supporting evidence: ev-prom-42/i)).toBeInTheDocument();

    // 5. Draft Postmortem separates facts, hypotheses, and action items
    await user.click(screen.getByRole("button", { name: "Draft Postmortem" }));
    expect(await screen.findByText("Postmortem Draft (Human Review Required)")).toBeInTheDocument();
    expect(screen.getByText("Incident #42 opened with severity critical.")).toBeInTheDocument();
    expect(screen.getByText("[Human Review] Verify rollback criteria.")).toBeInTheDocument();

    // 6. Topology shows impacted node and declared provenance
    await user.click(screen.getByRole("link", { name: "Topology" }));
    expect(
      await screen.findByRole("img", { name: "Service dependency topology graph" })
    ).toBeInTheDocument();
    expect(screen.getByText("Impacted (1 active)")).toBeInTheDocument();
    expect(screen.getByText("declared")).toBeInTheDocument();
  });

  it("enforces read-only mode for viewer role on incident detail", async () => {
    render(
      <MemoryRouter initialEntries={["/incidents/inc-42"]}>
        <AuthProvider fetchImpl={createControlledBackendFetch("viewer")}>
          <AppRoutes />
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText(/Read-only view \(viewer role\)/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Acknowledge" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run AI Investigation" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Draft Postmortem" })).not.toBeInTheDocument();
  });
});
