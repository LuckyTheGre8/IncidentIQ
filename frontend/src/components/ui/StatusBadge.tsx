import type { IncidentSeverity, IncidentStatus } from "../../lib/api/types";

const SEVERITY_STYLES: Record<
  IncidentSeverity,
  { bg: string; fg: string; label: string }
> = {
  critical: {
    bg: "var(--iq-sev-critical-bg)",
    fg: "var(--iq-sev-critical-fg)",
    label: "Critical",
  },
  high: {
    bg: "var(--iq-sev-high-bg)",
    fg: "var(--iq-sev-high-fg)",
    label: "High",
  },
  medium: {
    bg: "var(--iq-sev-medium-bg)",
    fg: "var(--iq-sev-medium-fg)",
    label: "Medium",
  },
  low: {
    bg: "var(--iq-sev-low-bg)",
    fg: "var(--iq-sev-low-fg)",
    label: "Low",
  },
  informational: {
    bg: "var(--iq-sev-info-bg)",
    fg: "var(--iq-sev-info-fg)",
    label: "Info",
  },
};

export function SeverityBadge({ severity }: { severity: IncidentSeverity }) {
  const style = SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.informational;
  return (
    <span
      className="iq-badge"
      style={{ background: style.bg, color: style.fg }}
      aria-label={`Severity: ${style.label}`}
    >
      {style.label}
    </span>
  );
}

const STATUS_STYLES: Record<
  IncidentStatus,
  { bg: string; fg: string; label: string }
> = {
  open: {
    bg: "var(--iq-err-bg)",
    fg: "var(--iq-err-fg)",
    label: "Open",
  },
  acknowledged: {
    bg: "var(--iq-warn-bg)",
    fg: "var(--iq-warn-fg)",
    label: "Acknowledged",
  },
  investigating: {
    bg: "var(--iq-sev-low-bg)",
    fg: "var(--iq-sev-low-fg)",
    label: "Investigating",
  },
  resolved: {
    bg: "var(--iq-ok-bg)",
    fg: "var(--iq-ok-fg)",
    label: "Resolved",
  },
  closed: {
    bg: "var(--iq-sev-info-bg)",
    fg: "var(--iq-sev-info-fg)",
    label: "Closed",
  },
};

export function StatusBadge({ status }: { status: IncidentStatus }) {
  const style = STATUS_STYLES[status] ?? STATUS_STYLES.open;
  return (
    <span
      className="iq-badge"
      style={{ background: style.bg, color: style.fg }}
      aria-label={`Status: ${style.label}`}
    >
      {style.label}
    </span>
  );
}
