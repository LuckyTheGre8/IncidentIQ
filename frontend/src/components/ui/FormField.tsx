import type { ReactNode } from "react";

export function FormField({
  id,
  label,
  error,
  hint,
  children,
}: {
  id: string;
  label: string;
  error?: string | null;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <div style={{ marginBottom: "1rem" }}>
      <label
        htmlFor={id}
        style={{
          display: "block",
          fontWeight: 600,
          fontSize: "0.875rem",
          marginBottom: "0.35rem",
        }}
      >
        {label}
      </label>
      {children}
      {hint && !error && (
        <div
          id={`${id}-hint`}
          style={{
            fontSize: "0.8rem",
            color: "var(--iq-text-muted)",
            marginTop: "0.3rem",
          }}
        >
          {hint}
        </div>
      )}
      {error && (
        <div
          id={`${id}-error`}
          role="alert"
          style={{
            fontSize: "0.82rem",
            color: "var(--iq-sev-critical-fg)",
            marginTop: "0.3rem",
          }}
        >
          {error}
        </div>
      )}
    </div>
  );
}
