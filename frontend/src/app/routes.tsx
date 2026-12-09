import { Navigate, Route, Routes } from "react-router-dom";
import { LoginPage } from "../features/auth/LoginPage";
import { RequireAuth } from "../features/auth/RequireAuth";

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
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/overview"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Overview"
              description="Active incidents, affected services, and recent deployments."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/incidents"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Incidents"
              description="Searchable and filterable incident queue."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/incidents/:incidentId"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Incident Detail"
              description="Timeline, alerts, evidence panels, and advisory AI investigations."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/services"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Services"
              description="Monitored service catalog, ownership, and runbooks."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/topology"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Topology"
              description="Service dependency graph with declared and observed edges."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/reliability"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Reliability"
              description="SLO compliance, error budgets, and MTTD/MTTA/MTTR analytics."
            />
          </RequireAuth>
        }
      />
      <Route
        path="/settings"
        element={
          <RequireAuth>
            <RoutePlaceholder
              title="Settings"
              description="Organization memberships, integrations, and AI provider settings."
            />
          </RequireAuth>
        }
      />
      <Route path="*" element={<Navigate to="/overview" replace />} />
    </Routes>
  );
}
