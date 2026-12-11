import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { DataTable, type ColumnDef } from "../../components/ui/DataTable";
import { FilterBar } from "../../components/ui/FilterBar";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import { SeverityBadge, StatusBadge } from "../../components/ui/StatusBadge";
import { ApiError } from "../../lib/api/client";
import type { Incident, Service } from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

type SeverityQuickView = "all" | "active" | "critical" | "high" | "medium" | "low";

export function IncidentsListPage() {
  const { client, activeOrgId } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();

  const [items, setItems] = useState<Incident[]>([]);
  const [servicesById, setServicesById] = useState<Record<string, Service>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const search = searchParams.get("q") ?? "";
  const statusFilter = searchParams.get("status") ?? "all";
  const severityFilter = searchParams.get("severity") ?? "all";
  const serviceFilter = searchParams.get("service_id") ?? "all";

  const updateParam = useCallback(
    (key: string, value: string, defaultVal = "all") => {
      const next = new URLSearchParams(searchParams);
      if (!value || value === defaultVal) {
        next.delete(key);
      } else {
        next.set(key, value);
      }
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams]
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incRes, svcRes] = await Promise.all([
        client.listIncidents(),
        client.listServices().catch(() => ({ items: [] as Service[] })),
      ]);
      setItems(incRes.items ?? []);
      const map: Record<string, Service> = {};
      for (const s of svcRes.items ?? []) {
        map[s.id] = s;
      }
      setServicesById(map);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load incidents")
      );
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const counts = useMemo(() => {
    let active = 0;
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const inc of items) {
      if (inc.status !== "resolved" && inc.status !== "closed") active++;
      if (inc.severity === "critical") critical++;
      else if (inc.severity === "high") high++;
      else if (inc.severity === "medium") medium++;
      else if (inc.severity === "low") low++;
    }
    return { all: items.length, active, critical, high, medium, low };
  }, [items]);

  const activeQuickView: SeverityQuickView = useMemo(() => {
    if (statusFilter === "active") return "active";
    if (
      severityFilter === "critical" ||
      severityFilter === "high" ||
      severityFilter === "medium" ||
      severityFilter === "low"
    ) {
      return severityFilter;
    }
    return "all";
  }, [statusFilter, severityFilter]);

  function applyQuickView(view: SeverityQuickView) {
    const next = new URLSearchParams(searchParams);
    next.delete("severity");
    if (view === "active") {
      next.set("status", "active");
    } else if (view === "all") {
      next.delete("status");
    } else {
      next.delete("status");
      next.set("severity", view);
    }
    setSearchParams(next, { replace: true });
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((inc) => {
      if (statusFilter === "active") {
        if (inc.status === "resolved" || inc.status === "closed") return false;
      } else if (statusFilter !== "all" && inc.status !== statusFilter) {
        return false;
      }
      if (severityFilter !== "all" && inc.severity !== severityFilter) {
        return false;
      }
      if (serviceFilter !== "all" && inc.service_id !== serviceFilter) {
        return false;
      }
      if (
        q &&
        !inc.title.toLowerCase().includes(q) &&
        !`#${inc.incident_number}`.includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [items, search, statusFilter, severityFilter, serviceFilter]);

  const columns: Array<ColumnDef<Incident>> = [
    {
      key: "number",
      header: "Incident",
      render: (inc) => (
        <Link to={`/incidents/${inc.id}`}>
          #{inc.incident_number} · {inc.title}
        </Link>
      ),
    },
    {
      key: "service",
      header: "Service",
      render: (inc) => {
        const svc = inc.service_id ? servicesById[inc.service_id] : undefined;
        return svc ? (
          <span>
            {svc.name}{" "}
            <span style={{ color: "var(--iq-text-muted)", fontSize: "0.8rem" }}>
              ({svc.environment})
            </span>
          </span>
        ) : (
          <span style={{ color: "var(--iq-text-muted)" }}>Unspecified</span>
        );
      },
    },
    {
      key: "severity",
      header: "Severity",
      render: (inc) => <SeverityBadge severity={inc.severity} />,
    },
    {
      key: "status",
      header: "Status",
      render: (inc) => <StatusBadge status={inc.status} />,
    },
    {
      key: "opened_at",
      header: "Opened",
      render: (inc) => (
        <span style={{ color: "var(--iq-text-muted)" }}>
          {new Date(inc.opened_at).toLocaleString()}
        </span>
      ),
    },
  ];

  const quickViews: Array<{ key: SeverityQuickView; label: string; count: number }> = [
    { key: "all", label: "All", count: counts.all },
    { key: "active", label: "Active", count: counts.active },
    { key: "critical", label: "Critical", count: counts.critical },
    { key: "high", label: "High", count: counts.high },
    { key: "medium", label: "Medium", count: counts.medium },
    { key: "low", label: "Low", count: counts.low },
  ];

  return (
    <>
      <PageHeader
        title="Incidents"
        subtitle="Active and historical incidents scoped to the selected organization."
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

      <Panel title="Incident Queue">
        <div
          role="group"
          aria-label="Severity and activity quick views"
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "0.5rem",
            marginBottom: "1rem",
          }}
        >
          {quickViews.map((v) => {
            const pressed = activeQuickView === v.key;
            return (
              <button
                key={v.key}
                type="button"
                aria-pressed={pressed}
                className={pressed ? "iq-btn iq-btn-primary" : "iq-btn"}
                onClick={() => applyQuickView(v.key)}
              >
                {v.label} ({v.count})
              </button>
            );
          })}
        </div>

        <FilterBar
          searchId="incident-search"
          searchLabel="Search incidents"
          searchPlaceholder="Search by title or #number"
          searchValue={search}
          onSearchChange={(val) => updateParam("q", val, "")}
          selects={[
            {
              id: "incident-status-filter",
              label: "Status",
              value: statusFilter,
              onChange: (val) => updateParam("status", val),
              options: [
                { value: "all", label: "All statuses" },
                { value: "active", label: "Active (non-resolved)" },
                { value: "open", label: "Open" },
                { value: "acknowledged", label: "Acknowledged" },
                { value: "investigating", label: "Investigating" },
                { value: "resolved", label: "Resolved" },
                { value: "closed", label: "Closed" },
              ],
            },
            {
              id: "incident-severity-filter",
              label: "Severity",
              value: severityFilter,
              onChange: (val) => updateParam("severity", val),
              options: [
                { value: "all", label: "All severities" },
                { value: "critical", label: "Critical" },
                { value: "high", label: "High" },
                { value: "medium", label: "Medium" },
                { value: "low", label: "Low" },
                { value: "informational", label: "Info" },
              ],
            },
          ]}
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
                : "Unable to load incidents"
            }
            message={error.message}
            onRetry={load}
          />
        ) : (
          <DataTable
            caption="Organization incidents"
            columns={columns}
            rows={filtered}
            rowKey={(inc) => inc.id}
            loading={loading}
            emptyTitle="No incidents match"
            emptyMessage="No incidents matched the current filters."
          />
        )}
      </Panel>
    </>
  );
}
