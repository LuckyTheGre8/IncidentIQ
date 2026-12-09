import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { PageHeader } from "../components/ui/PageHeader";
import { StateNotice } from "../components/ui/StateNotice";
import { LoginPage } from "../features/auth/LoginPage";
import { RequireAuth } from "../features/auth/RequireAuth";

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
          <ShellPage
            title="Overview"
            subtitle="Active incidents, affected services, and recent deployments."
            noticeTitle="Overview workspace ready"
            noticeMessage="Live overview metrics will load from the control plane."
          />
        }
      />
      <Route
        path="/incidents"
        element={
          <ShellPage
            title="Incidents"
            subtitle="Searchable and filterable incident queue."
            noticeTitle="Incident queue ready"
            noticeMessage="Incidents load from /api/v1/incidents."
          />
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
          <ShellPage
            title="Services"
            subtitle="Monitored service catalog, ownership, and runbooks."
            noticeTitle="Service catalog ready"
            noticeMessage="Services load from /api/v1/services."
          />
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
