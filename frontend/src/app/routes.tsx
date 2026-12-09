import { Navigate, Route, Routes } from "react-router-dom";

interface RoutePlaceholderProps {
  title: string;
  description: string;
}

function RoutePlaceholder({ title, description }: RoutePlaceholderProps) {
  return (
    <main id="main-content" tabIndex={-1} style={{ padding: "2rem" }}>
      <h1>{title}</h1>
      <p style={{ color: "var(--iq-text-muted)" }}>{description}</p>
    </main>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route
        path="/login"
        element={
          <RoutePlaceholder
            title="Sign in to IncidentIQ"
            description="Authenticate with your workspace token to access incident operations."
          />
        }
      />
      <Route
        path="/overview"
        element={
          <RoutePlaceholder
            title="Overview"
            description="Active incidents, affected services, and recent deployments."
          />
        }
      />
      <Route
        path="/incidents"
        element={
          <RoutePlaceholder
            title="Incidents"
            description="Searchable and filterable incident queue."
          />
        }
      />
      <Route
        path="/incidents/:incidentId"
        element={
          <RoutePlaceholder
            title="Incident Detail"
            description="Timeline, alerts, evidence panels, and advisory AI investigations."
          />
        }
      />
      <Route
        path="/services"
        element={
          <RoutePlaceholder
            title="Services"
            description="Monitored service catalog, ownership, and runbooks."
          />
        }
      />
      <Route
        path="/topology"
        element={
          <RoutePlaceholder
            title="Topology"
            description="Service dependency graph with declared and observed edges."
          />
        }
      />
      <Route
        path="/reliability"
        element={
          <RoutePlaceholder
            title="Reliability"
            description="SLO compliance, error budgets, and MTTD/MTTA/MTTR analytics."
          />
        }
      />
      <Route
        path="/settings"
        element={
          <RoutePlaceholder
            title="Settings"
            description="Organization memberships, integrations, and AI provider settings."
          />
        }
      />
      <Route path="*" element={<Navigate to="/overview" replace />} />
    </Routes>
  );
}
