import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "./AuthContext";

export function RequireAuth({ children }: { children: ReactNode }) {
  const { status, me, signOut } = useAuth();
  const location = useLocation();

  if (status === "loading") {
    return (
      <main
        id="main-content"
        tabIndex={-1}
        role="status"
        aria-live="polite"
        style={{ padding: "2rem" }}
      >
        Loading workspace session...
      </main>
    );
  }

  if (status === "unauthenticated") {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: location.pathname + location.search }}
      />
    );
  }

  if (me && me.memberships.length === 0) {
    return (
      <main id="main-content" tabIndex={-1} style={{ padding: "2rem" }}>
        <section className="iq-card" style={{ maxWidth: "520px" }}>
          <h1 style={{ marginTop: 0 }}>No Organization Access</h1>
          <p style={{ color: "var(--iq-text-muted)" }}>
            Signed in as <strong>{me.user.email || me.user.subject}</strong>,
            but no active organization memberships were returned by{" "}
            <code>/api/v1/me</code>. Ask an administrator to grant access.
          </p>
          <button type="button" className="iq-btn" onClick={signOut}>
            Sign out
          </button>
        </section>
      </main>
    );
  }

  return <>{children}</>;
}
