import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DataTable, type ColumnDef } from "../../components/ui/DataTable";
import { FilterBar } from "../../components/ui/FilterBar";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import { SeverityBadge, StatusBadge } from "../../components/ui/StatusBadge";
import { ApiError } from "../../lib/api/client";
import type { Incident } from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

export function IncidentsListPage() {
  const { client, activeOrgId } = useAuth();
  const [items, setItems] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.listIncidents();
      setItems(res.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err : new Error("Failed to load incidents"));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((inc) => {
      if (statusFilter !== "all" && inc.status !== statusFilter) return false;
      if (severityFilter !== "all" && inc.severity !== severityFilter)
        return false;
      if (q && !inc.title.toLowerCase().includes(q) && !`#${inc.incident_number}`.includes(q)) {
        return false;
      }
      return true;
    });
  }, [items, search, statusFilter, severityFilter]);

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

  return (
    <>
      <PageHeader
        title="Incidents"
        subtitle="Active and historical incidents scoped to the selected organization."
      />
      <Panel title="Incident Queue">
        <FilterBar
          searchId="incident-search"
          searchLabel="Search incidents"
          searchPlaceholder="Search by title or #number"
          searchValue={search}
          onSearchChange={setSearch}
          selects={[
            {
              id: "incident-status-filter",
              label: "Status",
              value: statusFilter,
              onChange: setStatusFilter,
              options: [
                { value: "all", label: "All statuses" },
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
              onChange: setSeverityFilter,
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
            variant={error instanceof ApiError && error.isForbidden ? "forbidden" : "error"}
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
