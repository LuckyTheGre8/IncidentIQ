import { useState, type FormEvent } from "react";
import { FormField } from "../../components/ui/FormField";
import { Panel } from "../../components/ui/Panel";
import { StateNotice } from "../../components/ui/StateNotice";
import type { TimelineEvent } from "../../lib/api/types";

export function TimelinePanel({
  events,
  canWrite,
  submitting,
  onAddComment,
}: {
  events: TimelineEvent[];
  canWrite: boolean;
  submitting: boolean;
  onAddComment: (comment: string) => Promise<boolean>;
}) {
  const [comment, setComment] = useState("");
  const [fieldError, setFieldError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = comment.trim();
    if (!trimmed) {
      setFieldError("Comment text is required.");
      return;
    }
    setFieldError(null);
    const ok = await onAddComment(trimmed);
    if (ok) {
      setComment("");
    }
  }

  return (
    <Panel title="Timeline & Responder Notes">
      {events.length === 0 ? (
        <StateNotice
          variant="empty"
          title="No timeline events"
          message="Timeline activity will appear as alerts, transitions, and comments are recorded."
        />
      ) : (
        <ol
          style={{
            listStyle: "none",
            padding: 0,
            margin: "0 0 1rem",
            display: "grid",
            gap: "0.65rem",
          }}
        >
          {events.map((ev) => (
            <li
              key={ev.id}
              style={{
                paddingBottom: "0.65rem",
                borderBottom: "1px solid var(--iq-border)",
                fontSize: "0.88rem",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  gap: "0.5rem",
                  color: "var(--iq-text-muted)",
                  fontSize: "0.78rem",
                }}
              >
                <span>
                  {ev.event_type} ({ev.actor_type})
                </span>
                <span>{new Date(ev.created_at).toLocaleString()}</span>
              </div>
              <div style={{ marginTop: "0.2rem" }}>{ev.summary}</div>
            </li>
          ))}
        </ol>
      )}

      {canWrite && (
        <form onSubmit={handleSubmit} noValidate>
          <FormField
            id="timeline-comment-input"
            label="Add Timeline Note"
            error={fieldError}
          >
            <textarea
              id="timeline-comment-input"
              className="iq-input"
              rows={2}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Record observation, verification result, or handoff note..."
              aria-invalid={fieldError ? "true" : "false"}
            />
          </FormField>
          <button
            type="submit"
            className="iq-btn iq-btn-primary"
            disabled={submitting}
          >
            {submitting ? "Posting..." : "Add Note"}
          </button>
        </form>
      )}
    </Panel>
  );
}
