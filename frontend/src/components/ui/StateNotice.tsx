export type NoticeVariant = "loading" | "empty" | "error" | "forbidden";

export function StateNotice({
  variant,
  title,
  message,
  onRetry,
}: {
  variant: NoticeVariant;
  title: string;
  message: string;
  onRetry?: () => void;
}) {
  const isAlert = variant === "error" || variant === "forbidden";
  const bg = isAlert ? "var(--iq-err-bg)" : "var(--iq-surface-elevated)";
  const fg = isAlert ? "var(--iq-err-fg)" : "var(--iq-text)";

  return (
    <div
      role={isAlert ? "alert" : "status"}
      aria-live="polite"
      style={{
        background: bg,
        color: fg,
        border: "1px solid var(--iq-border)",
        borderRadius: "var(--iq-radius-md)",
        padding: "1rem 1.25rem",
      }}
    >
      <div style={{ fontWeight: 600, marginBottom: "0.25rem" }}>{title}</div>
      <div style={{ fontSize: "0.9rem", opacity: 0.92 }}>{message}</div>
      {onRetry && (
        <button
          type="button"
          className="iq-btn"
          style={{ marginTop: "0.75rem" }}
          onClick={onRetry}
        >
          Retry
        </button>
      )}
    </div>
  );
}
