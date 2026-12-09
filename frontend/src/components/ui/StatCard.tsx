export function StatCard({
  label,
  value,
  caption,
}: {
  label: string;
  value: string | number;
  caption?: string;
}) {
  return (
    <div className="iq-card">
      <div style={{ fontSize: "0.8rem", color: "var(--iq-text-muted)" }}>
        {label}
      </div>
      <div style={{ fontSize: "1.65rem", fontWeight: 700, margin: "0.25rem 0" }}>
        {value}
      </div>
      {caption && (
        <div style={{ fontSize: "0.8rem", color: "var(--iq-text-muted)" }}>
          {caption}
        </div>
      )}
    </div>
  );
}
