import { useCallback, useEffect, useState } from "react";
import { DataTable, type ColumnDef } from "../../components/ui/DataTable";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StatCard } from "../../components/ui/StatCard";
import { StateNotice } from "../../components/ui/StateNotice";
import { ApiError } from "../../lib/api/client";
import type { ReliabilityReport, SLOComplianceReport } from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

function formatDurationSeconds(sec?: number): string {
  if (sec === undefined || sec === null) return "Insufficient data";
  if (sec < 60) return `${sec.toFixed(1)}s`;
  return `${(sec / 60).toFixed(1)}m`;
}

export function ReliabilityPage() {
  const { client, activeOrgId } = useAuth();
  const [windowDays, setWindowDays] = useState(30);
  const [report, setReport] = useState<ReliabilityReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.getReliabilityReport(windowDays);
      setReport(res);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load reliability report")
      );
    } finally {
      setLoading(false);
    }
  }, [client, windowDays]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const sloColumns: Array<ColumnDef<SLOComplianceReport>> = [
    { key: "name", header: "SLO", render: (s) => <strong>{s.name}</strong> },
    { key: "type", header: "SLI Type", render: (s) => s.sli_type },
    {
      key: "target",
      header: "Target",
      render: (s) => `${s.target_percent}% (${s.window_days}d)`,
    },
    {
      key: "observed",
      header: "Observed",
      render: (s) =>
        s.observed_percent !== undefined
          ? `${s.observed_percent}%`
          : "Insufficient data",
    },
    {
      key: "budget",
      header: "Budget Remaining",
      render: (s) =>
        s.error_budget_remaining_minutes !== undefined
          ? `${s.error_budget_remaining_minutes.toFixed(1)}m / ${s.error_budget_minutes.toFixed(1)}m`
          : `${s.error_budget_minutes.toFixed(1)}m total`,
    },
    {
      key: "status",
      header: "Data Status",
      render: (s) => (
        <span
          className="iq-badge"
          style={{
            background:
              s.data_status === "ok"
                ? "var(--iq-ok-bg)"
                : "var(--iq-warn-bg)",
            color:
              s.data_status === "ok"
                ? "var(--iq-ok-fg)"
                : "var(--iq-warn-fg)",
          }}
        >
          {s.data_status}
        </span>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Reliability"
        subtitle="MTTD, MTTA, MTTR, incident trends, and rolling SLO error budgets based solely on recorded data."
        actions={
          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <label htmlFor="reliability-window-select" className="sr-only">
              Window days
            </label>
            <select
              id="reliability-window-select"
              className="iq-select"
              style={{ width: "auto" }}
              value={windowDays}
              onChange={(e) => setWindowDays(Number(e.target.value))}
            >
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
            </select>
          </div>
        }
      />

      {error ? (
        <StateNotice
          variant={
            error instanceof ApiError && error.isForbidden
              ? "forbidden"
              : "error"
          }
          title="Unable to load reliability report"
          message={error.message}
          onRetry={load}
        />
      ) : loading || !report ? (
        <StateNotice
          variant="loading"
          title="Loading reliability analytics..."
          message="Computing MTTD, MTTA, MTTR, and SLO error budgets from recorded lifecycle events."
        />
      ) : (
        <div style={{ display: "grid", gap: "1.25rem" }}>
          <div
            role="note"
            style={{
              background: "var(--iq-surface-elevated)",
              border: "1px solid var(--iq-border)",
              borderRadius: "var(--iq-radius-sm)",
              padding: "0.65rem 0.85rem",
              fontSize: "0.85rem",
              color: "var(--iq-text-muted)",
            }}
          >
            {report.limitations.join(" ")}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
              gap: "1rem",
            }}
          >
            <StatCard
              label="MTTD (Recorded Alerts)"
              value={formatDurationSeconds(report.lifecycle.mttd_seconds)}
              caption={`n=${report.lifecycle.mttd_sample_count} · ${report.lifecycle.formulas.mttd}`}
            />
            <StatCard
              label="MTTA (Acknowledge)"
              value={formatDurationSeconds(report.lifecycle.mtta_seconds)}
              caption={`n=${report.lifecycle.mtta_sample_count} · ${report.lifecycle.formulas.mtta}`}
            />
            <StatCard
              label="MTTR (Resolve)"
              value={formatDurationSeconds(report.lifecycle.mttr_seconds)}
              caption={`n=${report.lifecycle.mttr_sample_count} · ${report.lifecycle.formulas.mttr}`}
            />
            <StatCard
              label="Recorded Incidents"
              value={report.lifecycle.total_incidents}
              caption={`${report.lifecycle.active_incidents} active · ${report.lifecycle.resolved_or_closed_incidents} resolved/closed`}
            />
          </div>

          <Panel title="SLO Compliance & Error Budgets">
            <DataTable
              caption="SLO compliance"
              columns={sloColumns}
              rows={report.slo_compliance}
              rowKey={(s) => s.definition_id}
              emptyTitle="No SLO definitions"
              emptyMessage="Create SLO definitions via POST /api/v1/slos to track error budgets."
            />
          </Panel>

          <Panel title="Service Reliability Summary (Recorded Incidents)">
            <DataTable
              caption="Per-service reliability summary"
              columns={[
                { key: "service", header: "Service", render: (s) => s.service_name || s.service_slug },
                { key: "total", header: "Incidents", render: (s) => s.incident_count },
                { key: "active", header: "Active", render: (s) => s.active_count },
                { key: "mtta", header: "MTTA", render: (s) => formatDurationSeconds(s.mtta_seconds) },
                { key: "mttr", header: "MTTR", render: (s) => formatDurationSeconds(s.mttr_seconds) },
              ]}
              rows={report.by_service}
              rowKey={(s) => s.service_id}
              emptyTitle="No service incidents in window"
              emptyMessage="No incidents recorded for monitored services during this window."
            />
          </Panel>
        </div>
      )}
    </>
  );
}
