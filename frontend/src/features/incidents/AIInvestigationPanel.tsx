import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import type { Investigation, Postmortem } from "../../lib/api/types";

export function AIInvestigationPanel({
  investigations,
  postmortems,
  canWrite,
  busyAction,
  onRunInvestigation,
  onDraftPostmortem,
}: {
  investigations: Investigation[];
  postmortems: Postmortem[];
  canWrite: boolean;
  busyAction: string | null;
  onRunInvestigation: () => void;
  onDraftPostmortem: () => void;
}) {
  const latest = investigations[0] ?? null;
  const latestPM = postmortems[0] ?? null;

  return (
    <div style={{ display: "grid", gap: "1.25rem" }}>
      <Panel
        title="AI Investigation (Advisory-Only)"
        actions={
          canWrite ? (
            <div style={{ display: "flex", gap: "0.5rem" }}>
              <button
                type="button"
                className="iq-btn iq-btn-primary"
                disabled={busyAction !== null}
                onClick={onRunInvestigation}
              >
                {busyAction === "investigate-ai"
                  ? "Investigating..."
                  : "Run AI Investigation"}
              </button>
              <button
                type="button"
                className="iq-btn"
                disabled={busyAction !== null}
                onClick={onDraftPostmortem}
              >
                {busyAction === "draft-pm"
                  ? "Drafting..."
                  : "Draft Postmortem"}
              </button>
            </div>
          ) : undefined
        }
      >
        <div
          role="note"
          style={{
            background: "var(--iq-surface-elevated)",
            border: "1px solid var(--iq-border)",
            borderRadius: "var(--iq-radius-sm)",
            padding: "0.65rem 0.85rem",
            marginBottom: "0.9rem",
            fontSize: "0.84rem",
            color: "var(--iq-text-muted)",
          }}
        >
          Advisory-only analysis: AI hypotheses are not confirmed root causes
          and never execute automated remediation. Verify all claims against
          evidence IDs.
        </div>

        {!latest ? (
          <StateNotice
            variant="empty"
            title="No AI investigations yet"
            message="Run an advisory investigation to synthesize evidence-linked hypotheses and uncertainty."
          />
        ) : latest.status !== "completed" || !latest.report ? (
          <StateNotice
            variant="error"
            title={`AI Investigation ${latest.status}`}
            message={
              latest.error_message ||
              "AI provider was unavailable or returned invalid output; the incident remains preserved."
            }
          />
        ) : (
          <div style={{ display: "grid", gap: "0.9rem" }}>
            <div style={{ fontSize: "0.85rem", color: "var(--iq-text-muted)" }}>
              Provider: <strong>{latest.report.provider}</strong> (
              {latest.report.model}) · Confidence:{" "}
              <strong>{latest.report.confidence_band}</strong> ·{" "}
              {latest.evidence_count} evidence item(s)
            </div>

            <div>
              <strong>Summary:</strong> {latest.report.summary}
            </div>

            <div
              style={{
                padding: "0.65rem 0.85rem",
                background: "var(--iq-bg)",
                borderRadius: "var(--iq-radius-sm)",
                border: "1px solid var(--iq-border)",
                fontSize: "0.88rem",
              }}
            >
              <strong>Uncertainty & Limitations:</strong>{" "}
              {latest.report.uncertainty_explanation}
            </div>

            <div>
              <h3 style={{ margin: "0 0 0.5rem", fontSize: "0.95rem" }}>
                Ranked Hypotheses
              </h3>
              <div style={{ display: "grid", gap: "0.65rem" }}>
                {latest.report.hypotheses.map((h) => (
                  <div
                    key={h.rank}
                    style={{
                      padding: "0.75rem",
                      borderRadius: "var(--iq-radius-sm)",
                      border: "1px solid var(--iq-border)",
                      background: "var(--iq-bg)",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        gap: "0.45rem",
                        alignItems: "center",
                      }}
                    >
                      <strong>
                        #{h.rank} {h.title}
                      </strong>
                      <span
                        className="iq-badge"
                        style={{
                          background:
                            h.evidence_status === "unsupported"
                              ? "var(--iq-err-bg)"
                              : "var(--iq-ok-bg)",
                          color:
                            h.evidence_status === "unsupported"
                              ? "var(--iq-err-fg)"
                              : "var(--iq-ok-fg)",
                        }}
                      >
                        {h.evidence_status || "grounded"}
                      </span>
                      <span
                        className="iq-badge"
                        style={{ background: "var(--iq-surface-elevated)" }}
                      >
                        confidence: {h.confidence_band}
                      </span>
                    </div>
                    <p style={{ margin: "0.4rem 0", fontSize: "0.88rem" }}>
                      {h.explanation}
                    </p>
                    <div style={{ fontSize: "0.8rem", color: "var(--iq-text-muted)" }}>
                      Supporting evidence:{" "}
                      {h.supporting_evidence_ids.length > 0
                        ? h.supporting_evidence_ids.join(", ")
                        : "None"}
                      {" · "}
                      Contradicting:{" "}
                      {h.contradicting_evidence_ids.length > 0
                        ? h.contradicting_evidence_ids.join(", ")
                        : "None"}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {latest.report.recommended_verification_steps &&
              latest.report.recommended_verification_steps.length > 0 && (
                <div>
                  <h3 style={{ margin: "0 0 0.35rem", fontSize: "0.95rem" }}>
                    Recommended Verification Steps (Read-Only)
                  </h3>
                  <ul style={{ margin: 0, paddingLeft: "1.25rem", fontSize: "0.88rem" }}>
                    {latest.report.recommended_verification_steps.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                </div>
              )}

            {latest.report.missing_evidence &&
              latest.report.missing_evidence.length > 0 && (
                <div style={{ fontSize: "0.85rem", color: "var(--iq-warn-fg)" }}>
                  <strong>Missing evidence:</strong>{" "}
                  {latest.report.missing_evidence.join(" · ")}
                </div>
              )}
          </div>
        )}
      </Panel>

      {latestPM && (
        <Panel title="Postmortem Draft (Human Review Required)">
          <div style={{ display: "grid", gap: "0.75rem", fontSize: "0.88rem" }}>
            <div>
              <strong>Impact:</strong> {latestPM.impact_summary}
            </div>
            <div>
              <strong>Confirmed Facts:</strong>
              <ul style={{ margin: "0.25rem 0 0", paddingLeft: "1.25rem" }}>
                {latestPM.confirmed_facts.map((f, i) => (
                  <li key={i}>{f}</li>
                ))}
              </ul>
            </div>
            <div>
              <strong>Hypotheses & Uncertainty:</strong>
              <ul style={{ margin: "0.25rem 0 0", paddingLeft: "1.25rem" }}>
                {latestPM.hypotheses_and_uncertainty.map((h, i) => (
                  <li key={i}>{h}</li>
                ))}
              </ul>
            </div>
            <div>
              <strong>Action Items:</strong>
              <ul style={{ margin: "0.25rem 0 0", paddingLeft: "1.25rem" }}>
                {latestPM.action_items.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ul>
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}
