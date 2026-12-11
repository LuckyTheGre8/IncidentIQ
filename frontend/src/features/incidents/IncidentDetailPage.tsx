import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import { SeverityBadge, StatusBadge } from "../../components/ui/StatusBadge";
import { ApiError } from "../../lib/api/client";
import type {
  EvidenceItem,
  IncidentDetailResponse,
  Investigation,
  Postmortem,
  TimelineEvent,
} from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";
import { AIInvestigationPanel } from "./AIInvestigationPanel";
import { EvidencePanel } from "./EvidencePanel";
import { TimelinePanel } from "./TimelinePanel";

function canWriteIncidents(role?: string): boolean {
  return role === "owner" || role === "admin" || role === "responder";
}

export function IncidentDetailPage() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { client, activeOrgId, activeMembership } = useAuth();

  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [evidenceItems, setEvidenceItems] = useState<EvidenceItem[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [postmortems, setPostmortems] = useState<Postmortem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<ApiError | Error | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const canWrite = canWriteIncidents(activeMembership?.role);

  const load = useCallback(async () => {
    if (!incidentId) return;
    setLoading(true);
    setLoadError(null);
    try {
      const [incRes, tlRes, evRes, invRes, pmRes] = await Promise.all([
        client.getIncident(incidentId),
        client.listIncidentTimeline(incidentId),
        client.listIncidentEvidence(incidentId),
        client.listInvestigations(incidentId).catch(() => ({ items: [] as Investigation[] })),
        client.listPostmortems(incidentId).catch(() => ({ items: [] as Postmortem[] })),
      ]);
      setDetail(incRes);
      setTimeline(tlRes.items ?? []);
      setEvidenceItems(evRes.items ?? []);
      setInvestigations(invRes.items ?? []);
      setPostmortems(pmRes.items ?? []);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err : new Error("Failed to load incident detail")
      );
    } finally {
      setLoading(false);
    }
  }, [client, incidentId]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  async function handleTransition(
    action: "acknowledge" | "investigate" | "resolve" | "reopen" | "close"
  ) {
    if (!incidentId) return;
    setBusyAction(action);
    setActionError(null);
    try {
      await client.transitionIncident(incidentId, action);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : `Failed to ${action} incident`
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCollectEvidence() {
    if (!incidentId) return;
    setBusyAction("collect");
    setActionError(null);
    try {
      await client.collectIncidentEvidence(incidentId);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to collect evidence"
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCorrelate() {
    if (!incidentId) return;
    setBusyAction("correlate");
    setActionError(null);
    try {
      await client.correlateIncident(incidentId);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to run correlation"
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRunAIInvestigation() {
    if (!incidentId) return;
    setBusyAction("investigate-ai");
    setActionError(null);
    try {
      await client.runInvestigation(incidentId);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to run AI investigation"
      );
      await load();
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDraftPostmortem() {
    if (!incidentId) return;
    setBusyAction("draft-pm");
    setActionError(null);
    try {
      await client.draftPostmortem(incidentId);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to draft postmortem"
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAddComment(comment: string): Promise<boolean> {
    if (!incidentId) return false;
    setBusyAction("comment");
    setActionError(null);
    try {
      await client.addIncidentComment(incidentId, comment);
      await load();
      return true;
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Failed to post timeline note"
      );
      return false;
    } finally {
      setBusyAction(null);
    }
  }

  if (loading) {
    return (
      <StateNotice
        variant="loading"
        title="Loading incident..."
        message="Fetching incident metadata, alerts, correlations, timeline, and evidence."
      />
    );
  }

  if (loadError || !detail) {
    return (
      <StateNotice
        variant={
          loadError instanceof ApiError && loadError.isForbidden
            ? "forbidden"
            : "error"
        }
        title="Unable to load incident"
        message={loadError?.message ?? "Incident not found"}
        onRetry={load}
      />
    );
  }

  const { incident, alerts, correlations } = detail;

  return (
    <>
      <div style={{ marginBottom: "0.75rem", fontSize: "0.875rem" }}>
        <Link to="/incidents">← Back to Incidents</Link>
      </div>

      <PageHeader
        title={`#${incident.incident_number} · ${incident.title}`}
        subtitle={incident.description || "No incident description provided."}
        actions={
          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <SeverityBadge severity={incident.severity} />
            <StatusBadge status={incident.status} />
          </div>
        }
      />

      {actionError && (
        <div style={{ marginBottom: "1rem" }}>
          <StateNotice
            variant="error"
            title="Action failed"
            message={actionError}
          />
        </div>
      )}

      <div style={{ display: "grid", gap: "1.25rem" }}>
        <Panel title="Responder Actions">
          {!canWrite ? (
            <div style={{ color: "var(--iq-text-muted)", fontSize: "0.9rem" }}>
              Read-only view ({activeMembership?.role ?? "viewer"} role).
              Responder, admin, or owner permissions are required to modify
              incident state or collect evidence.
            </div>
          ) : (
            <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
              {incident.status === "open" && (
                <button
                  type="button"
                  className="iq-btn iq-btn-primary"
                  disabled={busyAction !== null}
                  onClick={() => void handleTransition("acknowledge")}
                >
                  Acknowledge
                </button>
              )}
              {(incident.status === "open" ||
                incident.status === "acknowledged") && (
                <button
                  type="button"
                  className="iq-btn"
                  disabled={busyAction !== null}
                  onClick={() => void handleTransition("investigate")}
                >
                  Start Investigating
                </button>
              )}
              {incident.status !== "resolved" &&
                incident.status !== "closed" && (
                  <button
                    type="button"
                    className="iq-btn"
                    disabled={busyAction !== null}
                    onClick={() => void handleTransition("resolve")}
                  >
                    Resolve
                  </button>
                )}
              {(incident.status === "resolved" ||
                incident.status === "closed") && (
                <button
                  type="button"
                  className="iq-btn"
                  disabled={busyAction !== null}
                  onClick={() => void handleTransition("reopen")}
                >
                  Reopen
                </button>
              )}
              {incident.status === "resolved" && (
                <button
                  type="button"
                  className="iq-btn"
                  disabled={busyAction !== null}
                  onClick={() => void handleTransition("close")}
                >
                  Close
                </button>
              )}
              <button
                type="button"
                className="iq-btn"
                disabled={busyAction !== null}
                onClick={() => void handleCorrelate()}
              >
                {busyAction === "correlate"
                  ? "Correlating..."
                  : "Run Correlation"}
              </button>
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
          <Panel title={`Linked Alerts (${alerts.length})`}>
            {alerts.length === 0 ? (
              <StateNotice
                variant="empty"
                title="No linked alerts"
                message="This incident was opened manually or has no linked Alertmanager signals."
              />
            ) : (
              <ul
                style={{
                  listStyle: "none",
                  padding: 0,
                  margin: 0,
                  display: "grid",
                  gap: "0.6rem",
                }}
              >
                {alerts.map((a) => (
                  <li
                    key={a.alert_event_id}
                    style={{
                      paddingBottom: "0.5rem",
                      borderBottom: "1px solid var(--iq-border)",
                      fontSize: "0.88rem",
                    }}
                  >
                    <div>
                      <strong>{a.title}</strong> ({a.status} · {a.severity})
                    </div>
                    <div
                      style={{
                        color: "var(--iq-text-muted)",
                        fontSize: "0.78rem",
                      }}
                    >
                      Fingerprint: <code>{a.fingerprint}</code> ·{" "}
                      {new Date(a.source_timestamp).toLocaleString()}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title={`Correlation Findings (${correlations.length})`}>
            {correlations.length === 0 ? (
              <StateNotice
                variant="empty"
                title="No correlations recorded"
                message="Run correlation to check topology dependencies and recent deployments."
              />
            ) : (
              <ul
                style={{
                  listStyle: "none",
                  padding: 0,
                  margin: 0,
                  display: "grid",
                  gap: "0.6rem",
                }}
              >
                {correlations.map((c) => (
                  <li
                    key={c.id}
                    style={{
                      paddingBottom: "0.5rem",
                      borderBottom: "1px solid var(--iq-border)",
                      fontSize: "0.88rem",
                    }}
                  >
                    <div>
                      <strong>{c.rule_name}</strong> ({c.confidence_label})
                    </div>
                    <div>{c.reason}</div>
                    <div
                      style={{
                        color: "var(--iq-text-muted)",
                        fontSize: "0.78rem",
                        marginTop: "0.2rem",
                      }}
                    >
                      {c.disclaimer ||
                        "Correlation only — not proof of causation."}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <EvidencePanel
          items={evidenceItems}
          canWrite={canWrite}
          collecting={busyAction === "collect"}
          onCollect={() => void handleCollectEvidence()}
        />

        <AIInvestigationPanel
          investigations={investigations}
          postmortems={postmortems}
          canWrite={canWrite}
          busyAction={busyAction}
          onRunInvestigation={() => void handleRunAIInvestigation()}
          onDraftPostmortem={() => void handleDraftPostmortem()}
        />

        <TimelinePanel
          events={timeline}
          canWrite={canWrite}
          submitting={busyAction === "comment"}
          onAddComment={handleAddComment}
        />
      </div>
    </>
  );
}
