import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "./AuthContext";

export function LoginPage() {
  const { status, error, signIn } = useAuth();
  const [tokenInput, setTokenInput] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();

  if (status === "authenticated") {
    const target =
      (location.state as { from?: string } | null)?.from || "/overview";
    return <Navigate to={target} replace />;
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = tokenInput.trim();
    if (!trimmed) {
      setFormError("Please enter a valid bearer token.");
      return;
    }
    setFormError(null);
    setSubmitting(true);
    const ok = await signIn(trimmed);
    setSubmitting(false);
    if (ok) {
      navigate("/overview", { replace: true });
    }
  }

  const displayError = formError || error;

  return (
    <main
      id="main-content"
      tabIndex={-1}
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: "1.5rem",
      }}
    >
      <section
        className="iq-card"
        style={{ width: "100%", maxWidth: "440px" }}
        aria-labelledby="login-heading"
      >
        <h1 id="login-heading" style={{ marginTop: 0, fontSize: "1.35rem" }}>
          Sign in to IncidentIQ
        </h1>
        <p style={{ color: "var(--iq-text-muted)", fontSize: "0.9rem" }}>
          Paste an OIDC or local-development Bearer token issued by your
          environment. Tokens are stored in session storage only.
        </p>

        <form onSubmit={handleSubmit} noValidate>
          <div style={{ marginBottom: "1rem" }}>
            <label
              htmlFor="auth-token-input"
              style={{
                display: "block",
                fontWeight: 600,
                fontSize: "0.875rem",
                marginBottom: "0.4rem",
              }}
            >
              Bearer Token
            </label>
            <input
              id="auth-token-input"
              name="token"
              type="password"
              autoComplete="off"
              className="iq-input"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              aria-invalid={displayError ? "true" : "false"}
              aria-describedby={displayError ? "login-error" : undefined}
              placeholder="Paste Bearer JWT"
            />
          </div>

          {displayError && (
            <div
              id="login-error"
              role="alert"
              style={{
                background: "var(--iq-err-bg)",
                color: "var(--iq-err-fg)",
                padding: "0.65rem 0.8rem",
                borderRadius: "var(--iq-radius-sm)",
                marginBottom: "1rem",
                fontSize: "0.875rem",
              }}
            >
              {displayError}
            </div>
          )}

          <button
            type="submit"
            className="iq-btn iq-btn-primary"
            style={{ width: "100%" }}
            disabled={submitting || status === "loading"}
          >
            {submitting || status === "loading" ? "Verifying..." : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}
