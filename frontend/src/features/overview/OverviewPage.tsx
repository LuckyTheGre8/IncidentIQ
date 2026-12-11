import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StatCard } from "../../components/ui/StatCard";
import { StateNotice } from "../../components/ui/StateNotice";
import { SeverityBadge, StatusBadge } from "../../components/ui/StatusBadge";
import { ApiError } from "../../lib/api/client";
import type {
  AlertEvent,
  Deployment,
  Incident,
  Service,
} from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

function isActiveStatus(status: Incident["status"]): boolean {
  return status !== "resolved" && status !== "closed";
}

export function OverviewPage() {
  const { client, activeOrgId } = useAuth();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [services, setServices] = useState<Service[]>([]);
  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [deployments, setDeployments] = useState<Deployment[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incRes, svcRes, alertRes, depRes] = await Promise.all([
        client.listIncidents(),
        client.listServices(),
        client.listAlerts(),
        client.listDeployments(),
      ]);
      setIncidents(incRes.items ?? []);
      setServices(svcRes.items ?? []);
      setAlerts(alertRes.items ?? []);
      setDeployments(depRes.items ?? []);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load overview data")
      );
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const activeIncidents = incidents.filter((inc) => isActiveStatus(inc.status));
  const criticalOrHigh = activeIncidents.filter(
    (inc) => inc.severity === "critical" || inc.severity === "high"
  );
  const firingAlerts = alerts.filter((a) => a.status === "firing");

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Service health, active incidents, firing alerts, and recent deployments."
        actions={
          <button
            type="button"
            className="iq-btn"
            onClick={() => void load()}
            disabled={loading}
          >
            Refresh
          </button>
        }
      />

      {error ? (
        <StateNotice
          variant={
            error instanceof ApiError && error.isForbidden
              ? "forbidden"
              : "error"
          }
          title={
            error instanceof ApiError && error.isForbidden
              ? "Permission Denied"
              : "Unable to load overview"
          }
          message={error.message}
          onRetry={load}
        />
      ) : loading ? (
        <StateNotice
          variant="loading"
          title="Loading overview..."
          message="Fetching incidents, services, alerts, and deployments."
        />
      ) : (
        <div style={{ display: "grid", gap: "1.25rem" }}>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
              gap: "1rem",
            }}
          >
            <StatCard
              label="Active Incidents"
              value={activeIncidents.length}
              caption={`${criticalOrHigh.length} critical/high`}
            />
            <StatCard
              label="Monitored Services"
              value={services.length}
              caption="Registered in catalog"
            />
            <StatCard
              label="Firing Alerts"
              value={firingAlerts.length}
              caption={`${alerts.length} total events`}
            />
            <StatCard
              label="Recent Deployments"
              value={deployments.length}
              caption="Change markers recorded"
            />
          </div>

          <Panel
            title="Service Health"
            actions={<Link to="/services">View all services</Link>}
          >
            {services.length === 0 ? (
              <StateNotice
                variant="empty"
                title="No services registered"
                message="No monitored services were returned for this organization."
              />
            ) : (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))",
                  gap: "0.85rem",
                }}
              >
                {services.map((svc) => {
                  const svcActive = activeIncidents.filter(
                    (inc) => inc.service_id === svc.id
                  );
                  const degraded = svcActive.length > 0;
                  return (
                    <div
                      key={svc.id}
                      style={{
                        padding: "0.85rem",
                        borderRadius: "var(--iq-radius-sm)",
                        border: "1px solid var(--iq-border)",
                        background: "var(--iq-bg)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "0.5rem",
                        }}
                      >
                        <strong>{svc.name}</strong>
                        <span
                          className="iq-badge"
                          style={{
                            background: degraded
                              ? "var(--iq-err-bg)"
                              : "var(--iq-ok-bg)",
                            color: degraded
                              ? "var(--iq-err-fg)"
                              : "var(--iq-ok-fg)",
                          }}
                        >
                          {degraded
                            ? `${svcActive.length} Active`
                            : "No Active Incidents"}
                        </span>
                      </div>
                      <div
                        style={{
                          fontSize: "0.82rem",
                          color: "var(--iq-text-muted)",
                          marginTop: "0.35rem",
                        }}
                      >
                        {svc.slug} · {svc.environment} · tier: {svc.tier}
                      </div>
                      {degraded && (
                        <div style={{ marginTop: "0.5rem", fontSize: "0.85rem" }}>
                          <Link to={`/incidents/${svcActive[0].id}`}>
                            Inspect #{svcActive[0].incident_number} ·{" "}
                            {svcActive[0].title}
                          </Link>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
              gap: "1rem",
            }}
          >
            <Panel
              title="Active Incidents"
              actions={<Link to="/incidents">All incidents</Link>}
            >
              {activeIncidents.length === 0 ? (
                <StateNotice
                  variant="empty"
                  title="No active incidents"
                  message="No open, acknowledged, or investigating incidents are currently recorded."
                />
              ) : (
                <ul
                  style={{
                    listStyle: "none",
                    padding: 0,
                    margin: 0,
                    display: "grid",
                    gap: "0.65rem",
                  }}
                >
                  {activeIncidents.slice(0, 6).map((inc) => (
                    <li
                      key={inc.id}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: "0.75rem",
                        paddingBottom: "0.55rem",
                        borderBottom: "1px solid var(--iq-border)",
                      }}
                    >
                      <div>
                        <Link to={`/incidents/${inc.id}`}>
                          #{inc.incident_number} · {inc.title}
                        </Link>
                      </div>
                      <div style={{ display: "flex", gap: "0.4rem" }}>
                        <SeverityBadge severity={inc.severity} />
                        <StatusBadge status={inc.status} />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel title="Recent Deployments">
              {deployments.length === 0 ? (
                <StateNotice
                  variant="empty"
                  title="No recent deployments"
                  message="No deployment or configuration change markers recorded."
                />
              ) : (
                <ul
                  style={{
                    listStyle: "none",
                    padding: 0,
                    margin: 0,
                    display: "grid",
                    gap: "0.65rem",
                  }}
                >
                  {deployments.slice(0, 6).map((dep) => (
                    <li
                      key={dep.id}
                      style={{
                        paddingBottom: "0.55rem",
                        borderBottom: "1px solid var(--iq-border)",
                        fontSize: "0.88rem",
                      }}
                    >
                      <div>
                        <strong>{dep.version}</strong> ({dep.change_type} ·{" "}
                        {dep.environment})
                      </div>
                      <div style={{ color: "var(--iq-text-muted)" }}>
                        {dep.summary || "No summary"} ·{" "}
                        {new Date(dep.deployed_at).toLocaleString()}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
        </div>
      )}
    </>
  );
}
