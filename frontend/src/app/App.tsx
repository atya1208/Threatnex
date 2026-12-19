import { useCallback, useEffect, useState } from "react";
import { AuditLogView } from "../features/audit/AuditLogView";
import { AuthPanel } from "../features/auth/AuthPanel";
import { fetchAuthStatus, submitLogout } from "../features/auth/authApi";
import type { AuthUser } from "../features/auth/types";
import { SchemaInspectorPanel } from "../features/schema-inspector/SchemaInspectorPanel";
import { SystemStatusPanel } from "../features/system-status/SystemStatusPanel";
import { UsersManagementView } from "../features/users/UsersManagementView";

type ThemeMode = "dark" | "light";
type RouteId = "status" | "schema" | "auth" | "users" | "audit";

interface NavItem {
  id: RouteId;
  label: string;
  protected: boolean;
  subtitle: string;
}

const THEME_STORAGE_KEY = "threatnex-theme";

const NAV_ITEMS: NavItem[] = [
  { id: "status", label: "System Status", protected: false, subtitle: "Live backend & DB probes" },
  {
    id: "schema",
    label: "Schema & Migrations",
    protected: false,
    subtitle: "ORM models & Alembic chain",
  },
  { id: "auth", label: "Authentication", protected: false, subtitle: "Sign in, bootstrap & session" },
  { id: "users", label: "Users & Roles", protected: true, subtitle: "Org RBAC & RLS controls" },
  { id: "audit", label: "Audit Log", protected: true, subtitle: "Read-only security events" },
];

function getInitialTheme(): ThemeMode {
  try {
    const stored = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    if (stored === "dark" || stored === "light") {
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  if (
    typeof globalThis.matchMedia === "function" &&
    globalThis.matchMedia("(prefers-color-scheme: light)").matches
  ) {
    return "light";
  }
  return "dark";
}

function parseRouteFromHash(): RouteId {
  const raw = globalThis.location.hash.replace(/^#\/?/, "").trim().toLowerCase();
  if (raw === "status" || raw === "schema" || raw === "auth" || raw === "users" || raw === "audit") {
    return raw;
  }
  return "status";
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [route, setRoute] = useState<RouteId>(parseRouteFromHash);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);

  const handleAuthChange = useCallback((user: AuthUser | null, token: string | null) => {
    setCurrentUser(user);
    setCsrfToken(token);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      globalThis.localStorage?.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors.
    }
  }, [theme]);

  useEffect(() => {
    const onHashChange = () => setRoute(parseRouteFromHash());
    globalThis.addEventListener("hashchange", onHashChange);
    return () => globalThis.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDrawerOpen(false);
    };
    globalThis.addEventListener("keydown", onKeyDown);
    return () => globalThis.removeEventListener("keydown", onKeyDown);
  }, []);

  // Hydrate in-memory auth state on shell mount without storing tokens in localStorage.
  useEffect(() => {
    let active = true;
    fetchAuthStatus()
      .then((res) => {
        if (!active) return;
        setCurrentUser(res.authenticated ? res.user : null);
        setCsrfToken(res.csrf_token ?? null);
      })
      .catch(() => {
        if (!active) return;
        setCurrentUser(null);
        setCsrfToken(null);
      });
    return () => {
      active = false;
    };
  }, []);

  const navigate = (nextRoute: RouteId) => {
    setRoute(nextRoute);
    setDrawerOpen(false);
    if (globalThis.location.hash !== `#/${nextRoute}`) {
      globalThis.location.hash = `#/${nextRoute}`;
    }
  };

  const handleTopbarLogout = async () => {
    if (!csrfToken) return;
    setLoggingOut(true);
    try {
      await submitLogout(csrfToken);
      setCurrentUser(null);
      setCsrfToken(null);
      navigate("auth");
    } finally {
      setLoggingOut(false);
    }
  };

  const activeNav = NAV_ITEMS.find((item) => item.id === route) ?? NAV_ITEMS[0];

  const renderProtectedNotice = (featureLabel: string) => (
    <section className="status-card" role="alert">
      <h2 className="panel-title">Authentication Required</h2>
      <p className="panel-subtitle">
        {featureLabel} is a protected route. Sign in to access organization-scoped data.
      </p>
      <div className="action-row">
        <button type="button" className="action-btn" onClick={() => navigate("auth")}>
          Go to Sign In
        </button>
      </div>
    </section>
  );

  return (
    <div className="app-shell">
      {drawerOpen && (
        <div
          className="drawer-backdrop"
          role="presentation"
          onClick={() => setDrawerOpen(false)}
        />
      )}

      <aside
        className={`shell-sidebar ${drawerOpen ? "shell-sidebar-open" : ""}`}
        aria-label="Primary navigation"
      >
        <div className="sidebar-brand">
          <div>
            <h1 className="brand-title brand-title-sm">THREATNEX</h1>
            <p className="brand-tagline brand-tagline-sm">Investigate. Correlate. Hunt. Understand.</p>
          </div>
          <button
            type="button"
            className="action-btn action-btn-secondary mobile-only-btn"
            onClick={() => setDrawerOpen(false)}
            aria-label="Close navigation menu"
          >
            Close
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const active = route === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${active ? "nav-item-active" : ""}`}
                aria-current={active ? "page" : undefined}
                onClick={() => navigate(item.id)}
              >
                <span className="nav-item-label">
                  {item.label}
                  {item.protected && !currentUser && (
                    <span className="tiny-pill tiny-pill-muted">Locked</span>
                  )}
                </span>
                <span className="nav-item-sub">{item.subtitle}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <span className="module-pill">M05 Shell · M08 Audit (v0.2.2)</span>
        </div>
      </aside>

      <div className="shell-main">
        <header className="shell-topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="action-btn action-btn-secondary mobile-only-btn"
              onClick={() => setDrawerOpen(true)}
              aria-label="Open navigation menu"
            >
              Menu
            </button>
            <div>
              <div className="topbar-title">{activeNav.label}</div>
              <div className="topbar-sub">{activeNav.subtitle}</div>
            </div>
          </div>

          <div className="topbar-right">
            {currentUser && (
              <div className="topbar-user">
                <span className="mono-strong">{currentUser.email}</span>
                {currentUser.role && <span className="tiny-pill">{currentUser.role}</span>}
              </div>
            )}

            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? "Light Mode" : "Dark Mode"}
            </button>

            {currentUser && (
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleTopbarLogout()}
                disabled={loggingOut}
              >
                {loggingOut ? "Signing Out..." : "Sign Out"}
              </button>
            )}
          </div>
        </header>

        <main className="shell-content">
          {route === "status" && <SystemStatusPanel />}
          {route === "schema" && <SchemaInspectorPanel />}
          {route === "auth" && <AuthPanel onAuthChange={handleAuthChange} />}
          {route === "users" &&
            (currentUser ? (
              <UsersManagementView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Users & Roles")
            ))}
          {route === "audit" &&
            (currentUser ? (
              <AuditLogView currentUser={currentUser} />
            ) : (
              renderProtectedNotice("Audit Log")
            ))}
        </main>

        <footer className="footer-note shell-footer">
          M02 database, M09 security, M03 authentication, M04 RBAC/RLS, M08 audit log, and M05
          application shell active. Dashboard (M06), workspace (M07), and settings (M10) arrive
          next.
        </footer>
      </div>
    </div>
  );
}
