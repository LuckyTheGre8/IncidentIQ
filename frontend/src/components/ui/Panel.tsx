import { useId, type ReactNode } from "react";

export function Panel({
  title,
  actions,
  children,
}: {
  title: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const headingId = useId();
  return (
    <section className="iq-card" aria-labelledby={headingId}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "0.75rem",
          marginBottom: "0.85rem",
        }}
      >
        <h2 id={headingId} style={{ margin: 0, fontSize: "1.05rem" }}>
          {title}
        </h2>
        {actions}
      </div>
      {children}
    </section>
  );
}
