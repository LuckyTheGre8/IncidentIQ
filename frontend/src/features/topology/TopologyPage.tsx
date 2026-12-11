import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DataTable, type ColumnDef } from "../../components/ui/DataTable";
import { PageHeader } from "../../components/ui/PageHeader";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import { ApiError } from "../../lib/api/client";
import type { Incident, TopologyGraph } from "../../lib/api/types";
import { useAuth } from "../auth/AuthContext";

export function TopologyPage() {
  const { client, activeOrgId } = useAuth();
  const [graph, setGraph] = useState<TopologyGraph | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | Error | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [topoRes, incRes] = await Promise.all([
        client.getTopology(),
        client.listIncidents().catch(() => ({ items: [] as Incident[] })),
      ]);
      setGraph(topoRes);
      setIncidents(incRes.items ?? []);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load topology")
      );
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load, activeOrgId]);

  const impactedServiceMap = useMemo(() => {
    const map: Record<string, Incident[]> = {};
    for (const inc of incidents) {
      if (
        inc.service_id &&
        inc.status !== "resolved" &&
        inc.status !== "closed"
      ) {
        map[inc.service_id] = [...(map[inc.service_id] ?? []), inc];
      }
    }
    return map;
  }, [incidents]);

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];

  const nodePositions = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    nodes.forEach((n, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      pos[n.service_id] = { x: 40 + col * 240, y: 30 + row * 120 };
    });
    return pos;
  }, [nodes]);

  const edgeColumns: Array<ColumnDef<TopologyGraph["edges"][number]>> = [
    {
      key: "source",
      header: "Source Service",
      render: (e) => e.source_slug || e.source_service_id,
    },
    {
      key: "target",
      header: "Target Dependency",
      render: (e) => e.target_slug || e.target_service_id,
    },
    { key: "env", header: "Environment", render: (e) => e.environment },
    {
      key: "provenance",
      header: "Provenance",
      render: (e) => (
        <span
          className="iq-badge"
          style={{
            background:
              e.provenance === "declared"
                ? "var(--iq-sev-low-bg)"
                : "var(--iq-warn-bg)",
            color:
              e.provenance === "declared"
                ? "var(--iq-sev-low-fg)"
                : "var(--iq-warn-fg)",
          }}
        >
          {e.provenance}
        </span>
      ),
    },
  ];

  const svgHeight = Math.max(180, Math.ceil(nodes.length / 3) * 120 + 40);

  return (
    <>
      <PageHeader
        title="Topology"
        subtitle="Service dependency graph preserving declared and observed provenance with impacted-node highlighting."
      />

      {error ? (
        <StateNotice
          variant={
            error instanceof ApiError && error.isForbidden
              ? "forbidden"
              : "error"
          }
          title="Unable to load topology"
          message={error.message}
          onRetry={load}
        />
      ) : loading ? (
        <StateNotice
          variant="loading"
          title="Loading topology..."
          message="Fetching service nodes and dependency edges."
        />
      ) : (
        <div style={{ display: "grid", gap: "1.25rem" }}>
          <Panel title={`Dependency Graph (${nodes.length} services, ${edges.length} edges)`}>
            {nodes.length === 0 ? (
              <StateNotice
                variant="empty"
                title="No topology nodes"
                message="Register services and dependencies to visualize topology."
              />
            ) : (
              <div style={{ overflowX: "auto" }}>
                <svg
                  role="img"
                  aria-label="Service dependency topology graph"
                  width="760"
                  height={svgHeight}
                  style={{
                    background: "var(--iq-bg)",
                    borderRadius: "var(--iq-radius-sm)",
                    border: "1px solid var(--iq-border)",
                  }}
                >
                  {edges.map((edge, idx) => {
                    const from = nodePositions[edge.source_service_id];
                    const to = nodePositions[edge.target_service_id];
                    if (!from || !to) return null;
                    return (
                      <line
                        key={edge.id ?? `${edge.source_service_id}-${edge.target_service_id}-${idx}`}
                        x1={from.x + 90}
                        y1={from.y + 32}
                        x2={to.x + 90}
                        y2={to.y + 32}
                        stroke={
                          edge.provenance === "declared" ? "#4c9aff" : "#eab308"
                        }
                        strokeWidth={2}
                        strokeDasharray={
                          edge.provenance === "observed" ? "5 4" : undefined
                        }
                      />
                    );
                  })}

                  {nodes.map((node) => {
                    const p = nodePositions[node.service_id];
                    const active = impactedServiceMap[node.service_id] ?? [];
                    const impacted = active.length > 0;
                    return (
                      <g
                        key={node.service_id}
                        transform={`translate(${p.x}, ${p.y})`}
                      >
                        <rect
                          width={180}
                          height={64}
                          rx={8}
                          fill="#121923"
                          stroke={impacted ? "#f87171" : "#263345"}
                          strokeWidth={impacted ? 2.5 : 1.5}
                        />
                        <text
                          x={12}
                          y={24}
                          fill="#eef3f9"
                          fontSize={13}
                          fontWeight="600"
                        >
                          {node.name}
                        </text>
                        <text x={12} y={44} fill="#9eb0c7" fontSize={11}>
                          {impacted
                            ? `Impacted (${active.length} active)`
                            : `${node.environment} · ${node.tier}`}
                        </text>
                      </g>
                    );
                  })}
                </svg>

                {Object.keys(impactedServiceMap).length > 0 && (
                  <div style={{ marginTop: "0.75rem", fontSize: "0.85rem" }}>
                    Impacted services:{" "}
                    {nodes
                      .filter((n) => (impactedServiceMap[n.service_id]?.length ?? 0) > 0)
                      .map((n) => {
                        const firstInc = impactedServiceMap[n.service_id][0];
                        return (
                          <Link
                            key={n.service_id}
                            to={`/incidents/${firstInc.id}`}
                            style={{ marginRight: "0.85rem" }}
                          >
                            {n.name} (#{firstInc.incident_number})
                          </Link>
                        );
                      })}
                  </div>
                )}
              </div>
            )}
          </Panel>

          <Panel title="Dependency Edges">
            <DataTable
              caption="Service dependency edges"
              columns={edgeColumns}
              rows={edges}
              rowKey={(e) =>
                e.id ?? `${e.source_service_id}-${e.target_service_id}-${e.provenance}`
              }
              emptyTitle="No dependency edges"
              emptyMessage="No declared or observed dependencies are recorded yet."
            />
          </Panel>
        </div>
      )}
    </>
  );
}
