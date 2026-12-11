import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { PageHeader } from "../components/ui/PageHeader";
import { StateNotice } from "../components/ui/StateNotice";
import { LoginPage } from "../features/auth/LoginPage";
import { RequireAuth } from "../features/auth/RequireAuth";
import { IncidentsListPage } from "../features/incidents/IncidentsListPage";
import { OverviewPage } from "../features/overview/OverviewPage";
import { ServicesPage } from "../features/services/ServicesPage";

function ShellPage({
  title,
  subtitle,
  noticeTitle,
  noticeMessage,
}: {
  title: string;
  subtitle: string;
  noticeTitle: string;
  noticeMessage: string;
}) {
  return (
    <RequireAuth>
      <AppShell>
        <PageHeader title={title} subtitle={subtitle} />
        <StateNotice variant="empty" title={noticeTitle} message={noticeMessage} />
      </AppShell>
    </RequireAuth>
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
            <AppShell>
              <OverviewPage />
            </AppShell>
          </RequireAuth>
        }
      />
      <Route
        path="/incidents"
        element={
          <RequireAuth>
            <AppShell>
              <IncidentsListPage />
            </AppShell>
          </RequireAuth>
        }
      />
      <Route
        path="/incidents/:incidentId"
        element={
          <ShellPage
            title="Incident Detail"
            subtitle="Timeline, alerts, evidence panels, and advisory AI investigations."
            noticeTitle="Incident detail ready"
            noticeMessage="Select an incident to inspect correlated evidence and AI hypotheses."
          />
        }
      />
      <Route
        path="/services"
        element={
          <RequireAuth>
            <AppShell>
              <ServicesPage />
            </AppShell>
          </RequireAuth>
        }
      />
      <Route
        path="/topology"
        element={
          <ShellPage
            title="Topology"
            subtitle="Service dependency graph with declared and observed edges."
            noticeTitle="Topology view ready"
            noticeMessage="Topology edges load from /api/v1/topology."
          />
        }
      />
      <Route
        path="/reliability"
        element={
          <ShellPage
            title="Reliability"
            subtitle="SLO compliance, error budgets, and MTTD/MTTA/MTTR analytics."
            noticeTitle="Reliability analytics"
            noticeMessage="SLI/SLO definitions and analytics are scheduled in CP-18."
          />
        }
      />
      <Route
        path="/settings"
        element={
          <ShellPage
            title="Settings"
            subtitle="Organization memberships, integrations, and AI provider settings."
            noticeTitle="Settings workspace"
            noticeMessage="Organization memberships and role context are shown above."
          />
        }
      />
      <Route path="*" element={<Navigate to="/overview" replace />} />
    </Routes>
  );
}
