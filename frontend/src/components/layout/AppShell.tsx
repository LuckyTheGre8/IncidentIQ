import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { useAuth } from "../../features/auth/AuthContext";
import "./AppShell.css";

const NAV_ITEMS = [
  { to: "/overview", label: "Overview" },
  { to: "/incidents", label: "Incidents" },
  { to: "/services", label: "Services" },
  { to: "/topology", label: "Topology" },
  { to: "/reliability", label: "Reliability" },
  { to: "/settings", label: "Settings" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const { me, activeOrgId, activeMembership, selectOrganization, signOut } =
    useAuth();

  const memberships = me?.memberships ?? [];
  const userLabel =
    me?.user.display_name || me?.user.email || me?.user.subject || "Operator";

  return (
    <div className="iq-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <header className="iq-topbar">
        <div className="iq-brand">
          <span>IncidentIQ</span>
          <span
            className="iq-badge"
            style={{
              background: "var(--iq-surface-elevated)",
              color: "var(--iq-text-muted)",
              border: "1px solid var(--iq-border)",
            }}
          >
            SRE Console
          </span>
        </div>

        <div className="iq-topbar-controls">
          {memberships.length > 0 && (
            <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
              <label
                htmlFor="org-switcher"
                style={{ fontSize: "0.82rem", color: "var(--iq-text-muted)" }}
              >
                Organization
              </label>
              <select
                id="org-switcher"
                className="iq-select"
                style={{ width: "auto", minWidth: "160px" }}
                value={activeOrgId ?? ""}
                onChange={(e) => selectOrganization(e.target.value)}
              >
                {memberships.map((m) => (
                  <option key={m.organization_id} value={m.organization_id}>
                    {m.organization_name} ({m.role})
                  </option>
                ))}
              </select>
            </div>
          )}

          <span style={{ fontSize: "0.875rem", color: "var(--iq-text-muted)" }}>
            {userLabel}
            {activeMembership ? ` · ${activeMembership.role}` : ""}
          </span>

          <button type="button" className="iq-btn" onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>

      <nav className="iq-sidebar" aria-label="Primary navigation">
        <ul className="iq-nav-list">
          {NAV_ITEMS.map((item) => (
            <li key={item.to}>
              <NavLink to={item.to} className="iq-nav-link">
                {item.label}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>

      <main id="main-content" className="iq-main" tabIndex={-1}>
        {children}
      </main>
    </div>
  );
}
