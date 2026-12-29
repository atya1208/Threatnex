import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  AuthApiError,
  fetchAuthStatus,
  submitBootstrap,
  submitLogin,
  submitLogout,
} from "./authApi";
import type { AuthStatusResponse, AuthUser } from "./types";

type PanelState = "loading" | "ready" | "error";

interface AuthPanelProps {
  onAuthChange?: (user: AuthUser | null, csrfToken: string | null) => void;
}

export function AuthPanel({ onAuthChange }: AuthPanelProps = {}) {
  const isMountedRef = useRef(true);
  const [panelState, setPanelState] = useState<PanelState>("loading");
  const [status, setStatus] = useState<AuthStatusResponse | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Form fields (kept in memory only — never persisted to localStorage)
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberDevice, setRememberDevice] = useState(false);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, [onAuthChange]);

  const loadStatus = useCallback(async () => {
    setPanelState("loading");
    setErrorMessage(null);
    try {
      const data = await fetchAuthStatus();
      if (!isMountedRef.current) return;
      setStatus(data);
      setCsrfToken(data.csrf_token ?? null);
      onAuthChange?.(data.authenticated ? data.user : null, data.csrf_token ?? null);
      setPanelState("ready");
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setStatus(null);
      setPanelState("error");
      setErrorMessage(
        err instanceof AuthApiError ? err.message : "Unable to load authentication status."
      );
    }
  }, [onAuthChange]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const handleBootstrap = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const result = await submitBootstrap({
        organization_name: orgName,
        organization_slug: orgSlug,
        display_name: displayName,
        email,
        password,
      });
      if (!isMountedRef.current) return;
      setPassword("");
      setCsrfToken(result.csrf_token);
      setStatus({
        configured: true,
        bootstrapped: true,
        authenticated: true,
        user: result.user,
        csrf_token: result.csrf_token,
      });
      onAuthChange?.(result.user, result.csrf_token);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof AuthApiError ? err.message : "Bootstrap setup failed.");
    } finally {
      if (isMountedRef.current) setSubmitting(false);
    }
  };

  const handleLogin = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const result = await submitLogin({ email, password });
      if (!isMountedRef.current) return;
      setPassword("");
      setCsrfToken(result.csrf_token);
      setStatus({
        configured: true,
        bootstrapped: true,
        authenticated: true,
        user: result.user,
        csrf_token: result.csrf_token,
      });
      onAuthChange?.(result.user, result.csrf_token);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof AuthApiError ? err.message : "Sign-in failed.");
    } finally {
      if (isMountedRef.current) setSubmitting(false);
    }
  };

  const handleLogout = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Refresh status and try signing out again.");
      return;
    }
    setSubmitting(true);
    setErrorMessage(null);
    try {
      await submitLogout(csrfToken);
      if (!isMountedRef.current) return;
      setCsrfToken(null);
      setStatus({
        configured: true,
        bootstrapped: true,
        authenticated: false,
        user: null,
        csrf_token: null,
      });
      onAuthChange?.(null, null);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof AuthApiError ? err.message : "Sign-out failed.");
    } finally {
      if (isMountedRef.current) setSubmitting(false);
    }
  };

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
        gap: "1.25rem",
        maxWidth: "980px",
        margin: "0 auto",
        alignItems: "stretch",
      }}
    >
      <aside
        aria-label="THREATNEX platform overview"
        style={{
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          gap: "1.25rem",
          padding: "1.5rem",
          borderRadius: "var(--tnx-radius-lg, 12px)",
          background: "#0b1220",
          color: "#f8fafc",
          border: "1px solid rgba(148, 163, 184, 0.22)",
          boxShadow: "0 24px 48px rgba(2, 6, 23, 0.55)",
        }}
      >
        <div style={{ display: "grid", gap: "0.75rem" }}>
          <div>
            <strong
              style={{
                fontSize: "1.1rem",
                letterSpacing: "0.08em",
                color: "var(--tnx-brand-accent, #22d3ee)",
              }}
            >
              THREATNEX
            </strong>
            <p
              style={{
                margin: "0.2rem 0 0",
                fontSize: "0.82rem",
                color: "var(--tnx-text-muted, #94a3b8)",
              }}
            >
              Cyber threat intelligence operations platform
            </p>
          </div>
          <h3 style={{ margin: "0.25rem 0 0", fontSize: "1.3rem", lineHeight: 1.35 }}>
            Monitor, correlate, and investigate cyber threats with clarity.
          </h3>
          <ul
            style={{
              margin: 0,
              paddingLeft: "1.15rem",
              display: "grid",
              gap: "0.45rem",
              fontSize: "0.86rem",
              color: "var(--tnx-text-secondary, #cbd5e1)",
            }}
          >
            <li>Global and India-focused threat monitoring</li>
            <li>IOC enrichment, correlation, and threat hunting</li>
            <li>Reporting, STIX/TAXII, analytics, and local AI support</li>
          </ul>
        </div>
        <p
          style={{
            margin: 0,
            fontSize: "0.76rem",
            color: "var(--tnx-text-muted, #94a3b8)",
            borderTop: "1px solid var(--tnx-border-subtle, #1e293b)",
            paddingTop: "0.75rem",
          }}
        >
          Authorized access only. Activity may be monitored for security purposes.
        </p>
      </aside>

    <section
      className="status-card"
      aria-labelledby="auth-heading"
      style={{
        margin: 0,
        backgroundColor: "#0f172a",
        color: "#f8fafc",
        border: "1px solid rgba(148, 163, 184, 0.22)",
        boxShadow: "0 24px 48px rgba(2, 6, 23, 0.65)",
        borderRadius: "var(--tnx-radius-lg, 12px)",
        padding: "1.5rem",
      }}
    >
      <div className="status-header">
        <div>
          <h2 id="auth-heading" className="panel-title">
            Sign in to THREATNEX
          </h2>
          <p className="panel-subtitle">
            Access your intelligence workspace securely.
          </p>
        </div>

        <span
          className={`status-badge ${
            status?.authenticated
              ? "status-connected"
              : panelState === "error"
                ? "status-unreachable"
                : "status-warn"
          }`}
        >
          {panelState === "loading"
            ? "Checking..."
            : panelState === "error"
              ? "Offline"
              : !status?.configured
                ? "DB Not Configured"
                : status.authenticated
                  ? "Signed In"
                  : !status.bootstrapped
                    ? "Setup Required"
                    : "Signed Out"}
        </span>
      </div>

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Authentication Notice:</strong> {errorMessage}
        </div>
      )}

      {panelState === "loading" && !status && (
        <p className="muted-line">Checking workspace authentication status...</p>
      )}

      {panelState === "error" && (
        <div>
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadStatus()}
          >
            Retry Auth Check
          </button>
        </div>
      )}

      {panelState === "ready" && status && !status.configured && (
        <div className="warn-box" role="alert">
          <strong>Database Required:</strong> Configure <code>DATABASE_URL</code> and apply
          migration <code>20261219_0002</code> to enable workspace setup and sign-in.
        </div>
      )}

      {panelState === "ready" && status && status.configured && status.authenticated && status.user && (
        <div className="auth-authenticated">
          <dl className="meta-grid">
            <div className="meta-item">
              <dt>Analyst</dt>
              <dd>{status.user.display_name ?? "—"}</dd>
            </div>
            <div className="meta-item">
              <dt>Email</dt>
              <dd>{status.user.email}</dd>
            </div>
            <div className="meta-item">
              <dt>Organization ID</dt>
              <dd>{status.user.organization_id ?? "—"}</dd>
            </div>
            <div className="meta-item">
              <dt>Last Login (UTC)</dt>
              <dd>{status.user.last_login_at ?? "Current session"}</dd>
            </div>
          </dl>
          <div className="action-row">
            <button
              type="button"
              className="action-btn"
              onClick={() => void handleLogout()}
              disabled={submitting}
            >
              {submitting ? "Signing Out..." : "Sign Out"}
            </button>
          </div>
        </div>
      )}

      {panelState === "ready" &&
        status &&
        status.configured &&
        !status.authenticated &&
        !status.bootstrapped && (
          <form className="auth-form" onSubmit={(e) => void handleBootstrap(e)}>
            <p className="muted-line">
              One-time setup: create the initial organization and administrator account.
            </p>
            <div className="form-grid">
              <label className="form-field">
                <span>Organization Name</span>
                <input
                  type="text"
                  className="filter-input"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  required
                  minLength={2}
                />
              </label>
              <label className="form-field">
                <span>Organization Slug</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="cert-unit"
                  value={orgSlug}
                  onChange={(e) => setOrgSlug(e.target.value)}
                  required
                  pattern="^[a-z0-9][a-z0-9-]*$"
                />
              </label>
              <label className="form-field">
                <span>Display Name</span>
                <input
                  type="text"
                  className="filter-input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                  minLength={2}
                />
              </label>
              <label className="form-field">
                <span>Username or Email</span>
                <input
                  type="email"
                  className="filter-input"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </label>
              <label className="form-field form-field-wide">
                <span>Password (minimum 12 characters)</span>
                <input
                  type="password"
                  className="filter-input"
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={12}
                />
              </label>
            </div>
            <div className="action-row">
              <button type="submit" className="action-btn" disabled={submitting}>
                {submitting ? "Initializing..." : "Initialize Workspace"}
              </button>
            </div>
          </form>
        )}

      {panelState === "ready" &&
        status &&
        status.configured &&
        !status.authenticated &&
        status.bootstrapped && (
          <form className="auth-form" onSubmit={(e) => void handleLogin(e)}>
            <div className="form-grid">
              <label className="form-field">
                <span>Username or Email</span>
                <input
                  type="email"
                  className="filter-input"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </label>
              <label className="form-field">
                <span>Password</span>
                <div style={{ display: "flex", gap: "0.4rem" }}>
                  <input
                    type={showPassword ? "text" : "password"}
                    className="filter-input"
                    style={{ flex: 1 }}
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                  />
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? "Hide" : "Show"}
                  </button>
                </div>
              </label>
            </div>
            <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "0.4rem",
                  fontSize: "0.82rem",
                }}
              >
                <input
                  type="checkbox"
                  checked={rememberDevice}
                  onChange={(e) => setRememberDevice(e.target.checked)}
                />
                <span>Remember this device</span>
              </label>
              <a
                href="#/about"
                className="revision-meta"
                style={{ fontSize: "0.82rem", textDecoration: "underline" }}
              >
                Contact administrator
              </a>
            </div>
            <div className="action-row">
              <button type="submit" className="action-btn" disabled={submitting}>
                {submitting ? "Signing In..." : "Sign In"}
              </button>
            </div>
          </form>
        )}
      <footer
        className="revision-meta"
        style={{
          marginTop: "1rem",
          paddingTop: "0.65rem",
          borderTop: "1px solid var(--tnx-border-subtle, #1e293b)",
          fontSize: "0.75rem",
        }}
      >
        THREATNEX v2.0.1 &bull; Authorized users only
      </footer>
    </section>
    </div>
  );
}
