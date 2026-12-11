import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import type { EvidenceItem } from "../../lib/api/types";

function isSafeHttpUrl(url?: string): boolean {
  return Boolean(url && (url.startsWith("https://") || url.startsWith("http://")));
}

function statusColors(status: EvidenceItem["status"]): {
  bg: string;
  fg: string;
  label: string;
} {
  if (status === "ok") {
    return { bg: "var(--iq-ok-bg)", fg: "var(--iq-ok-fg)", label: "OK" };
  }
  if (status === "partial") {
    return { bg: "var(--iq-warn-bg)", fg: "var(--iq-warn-fg)", label: "Partial" };
  }
  return { bg: "var(--iq-err-bg)", fg: "var(--iq-err-fg)", label: "Unavailable" };
}

export function EvidencePanel({
  items,
  canWrite,
  collecting,
  onCollect,
}: {
  items: EvidenceItem[];
  canWrite: boolean;
  collecting: boolean;
  onCollect: () => void;
}) {
  const hasDegraded = items.some(
    (item) => item.status === "partial" || item.status === "unavailable" || item.truncated
  );

  return (
    <Panel
      title="Telemetry Evidence (Metrics, Logs & Traces)"
      actions={
        canWrite ? (
          <button
            type="button"
            className="iq-btn"
            onClick={onCollect}
            disabled={collecting}
          >
            {collecting ? "Collecting..." : "Collect Evidence"}
          </button>
        ) : undefined
      }
    >
      {hasDegraded && (
        <div
          role="status"
          style={{
            background: "var(--iq-warn-bg)",
            color: "var(--iq-warn-fg)",
            padding: "0.65rem 0.85rem",
            borderRadius: "var(--iq-radius-sm)",
            marginBottom: "0.85rem",
            fontSize: "0.85rem",
          }}
        >
          Some telemetry backends reported partial, truncated, or unavailable
          evidence. Absence of telemetry does not prove healthy service behavior.
        </div>
      )}

      {items.length === 0 ? (
        <StateNotice
          variant="empty"
          title="No telemetry evidence collected"
          message="No Prometheus, Loki, or Tempo evidence items are attached yet. Empty results do not prove zero failure."
        />
      ) : (
        <div style={{ display: "grid", gap: "0.75rem" }}>
          {items.map((item) => {
            const st = statusColors(item.status);
            return (
              <article
                key={item.id}
                style={{
                  border: "1px solid var(--iq-border)",
                  borderRadius: "var(--iq-radius-sm)",
                  padding: "0.85rem",
                  background: "var(--iq-bg)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "0.5rem",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                    <code style={{ fontFamily: "var(--iq-font-mono)", fontSize: "0.8rem" }}>
                      {item.evidence_id}
                    </code>
                    <span className="iq-badge" style={{ background: "var(--iq-surface-elevated)" }}>
                      {item.source_type}
                    </span>
                    <span
                      className="iq-badge"
                      style={{ background: st.bg, color: st.fg }}
                      aria-label={`Evidence status: ${st.label}`}
                    >
                      {st.label}
                    </span>
                    {item.truncated && (
                      <span
                        className="iq-badge"
                        style={{ background: "var(--iq-warn-bg)", color: "var(--iq-warn-fg)" }}
                      >
                        Truncated
                      </span>
                    )}
                  </div>

                  {isSafeHttpUrl(item.source_ref) && (
                    <a
                      href={item.source_ref}
                      target="_blank"
                      rel="noreferrer"
                      style={{ fontSize: "0.82rem" }}
                    >
                      Open in backend
                    </a>
                  )}
                </div>

                <div style={{ marginTop: "0.45rem", fontWeight: 600, fontSize: "0.9rem" }}>
                  {item.query_summary}
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--iq-text-muted)", marginTop: "0.2rem" }}>
                  Window: {new Date(item.query_window_start).toLocaleString()} –{" "}
                  {new Date(item.query_window_end).toLocaleString()}
                </div>

                <pre
                  style={{
                    margin: "0.6rem 0 0",
                    padding: "0.6rem",
                    background: "var(--iq-surface)",
                    borderRadius: "var(--iq-radius-sm)",
                    fontFamily: "var(--iq-font-mono)",
                    fontSize: "0.78rem",
                    overflowX: "auto",
                    maxHeight: "180px",
                  }}
                >
                  {JSON.stringify(item.payload, null, 2)}
                </pre>
              </article>
            );
          })}
        </div>
      )}
    </Panel>
  );
}
