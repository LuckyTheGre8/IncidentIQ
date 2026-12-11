import { useCallback, useEffect, useMemo, useState } from "react";
import { DataTable, type ColumnDef } from "../../components/ui/DataTable";
import { FilterBar } from "../../components/ui/FilterBar";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import { ApiError } from "../../lib/api/client";
import type { Service } from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

function isSafeHttpUrl(url: string): boolean {
  return url.startsWith("https://") || url.startsWith("http://");
}

export function ServicesPage() {
  const { client, activeOrgId } = useAuth();
  const [services, setServices] = useState<Service[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);
  const [search, setSearch] = useState("");
  const [envFilter, setEnvFilter] = useState("all");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.listServices();
      setServices(res.items ?? []);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load services")
      );
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return services.filter((s) => {
      if (envFilter !== "all" && s.environment !== envFilter) return false;
      if (
        q &&
        !s.name.toLowerCase().includes(q) &&
        !s.slug.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [services, search, envFilter]);

  const columns: Array<ColumnDef<Service>> = [
    {
      key: "name",
      header: "Service",
      render: (s) => (
        <div>
          <strong>{s.name}</strong>
          <div style={{ fontSize: "0.8rem", color: "var(--iq-text-muted)" }}>
            {s.slug}
          </div>
        </div>
      ),
    },
    { key: "env", header: "Environment", render: (s) => s.environment },
    { key: "tier", header: "Tier", render: (s) => s.tier },
    {
      key: "owner",
      header: "Owner Team",
      render: (s) => s.owner_team || "Unassigned",
    },
    {
      key: "runbook",
      header: "Runbook",
      render: (s) =>
        s.runbook_url && isSafeHttpUrl(s.runbook_url) ? (
          <a href={s.runbook_url} target="_blank" rel="noreferrer">
            Open runbook
          </a>
        ) : (
          <span style={{ color: "var(--iq-text-muted)" }}>None</span>
        ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Services"
        subtitle="Monitored services, ownership metadata, and runbook links."
      />
      <Panel title="Service Catalog">
        <FilterBar
          searchId="service-search"
          searchLabel="Search services"
          searchPlaceholder="Filter by name or slug"
          searchValue={search}
          onSearchChange={setSearch}
          selects={[
            {
              id: "service-env-filter",
              label: "Environment",
              value: envFilter,
              onChange: setEnvFilter,
              options: [
                { value: "all", label: "All environments" },
                { value: "production", label: "Production" },
                { value: "staging", label: "Staging" },
                { value: "demo", label: "Demo" },
                { value: "development", label: "Development" },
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
            title="Unable to load services"
            message={error.message}
            onRetry={load}
          />
        ) : (
          <DataTable
            caption="Service catalog"
            columns={columns}
            rows={filtered}
            rowKey={(s) => s.id}
            loading={loading}
            emptyTitle="No services found"
            emptyMessage="No services match the current filter."
          />
        )}
      </Panel>
    </>
  );
}
