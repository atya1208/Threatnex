import { useCallback, useEffect, useState } from "react";
import { AuditLogView } from "../features/audit/AuditLogView";
import { AuthPanel } from "../features/auth/AuthPanel";
import { fetchAuthStatus, submitLogout } from "../features/auth/authApi";
import type { AuthUser } from "../features/auth/types";
import { BookmarksView } from "../features/bookmarks/BookmarksView";
import { CampaignsView } from "../features/campaigns/CampaignsView";
import { CertInView } from "../features/certin/CertInView";
import { CorrelationView } from "../features/correlation/CorrelationView";
import { DashboardView } from "../features/dashboard/DashboardView";
import { EnrichmentView } from "../features/enrichment/EnrichmentView";
import { FeedsView } from "../features/feeds/FeedsView";
import { GlobalFeedView } from "../features/global-feed/GlobalFeedView";
import { IocClassificationView } from "../features/ioc-classification/IocClassificationView";
import { BulkImportView } from "../features/ioc-imports/BulkImportView";
import { IocManagerView } from "../features/iocs/IocManagerView";
import { MalwareView } from "../features/malware/MalwareView";
import { ProcessingView } from "../features/processing/ProcessingView";
import { RiskAssessmentView } from "../features/risk-assessment/RiskAssessmentView";
import { SchemaInspectorPanel } from "../features/schema-inspector/SchemaInspectorPanel";
import { SearchView } from "../features/search/SearchView";
import { SettingsView } from "../features/settings/SettingsView";
import type { UserPreferences } from "../features/settings/SettingsView";
import { SourcesView } from "../features/sources/SourcesView";
import { SystemStatusPanel } from "../features/system-status/SystemStatusPanel";
import { ThreatActorsView } from "../features/threat-actors/ThreatActorsView";
import { UsersManagementView } from "../features/users/UsersManagementView";
import { VulnerabilitiesView } from "../features/vulnerabilities/VulnerabilitiesView";
import { WorkspaceView } from "../features/workspace/WorkspaceView";

type ThemeMode = "dark" | "light";
type RouteId =
  | "status"
  | "dashboard"
  | "workspace"
  | "sources"
  | "feeds"
  | "certin"
  | "global-feed"
  | "search"
  | "processing"
  | "correlations"
  | "bookmarks"
  | "iocs"
  | "ioc-import"
  | "ioc-classification"
  | "enrichment"
  | "risk-assessment"
  | "threat-actors"
  | "malware"
  | "campaigns"
  | "vulnerabilities"
  | "schema"
  | "auth"
  | "users"
  | "audit"
  | "settings";

interface NavItem {
  id: RouteId;
  label: string;
  protected: boolean;
  subtitle: string;
}

const THEME_STORAGE_KEY = "threatnex-theme";

const NAV_ITEMS: NavItem[] = [
  { id: "status", label: "System Status", protected: false, subtitle: "Live backend & DB probes" },
  { id: "dashboard", label: "Dashboard", protected: true, subtitle: "Org KPIs & activity" },
  {
    id: "workspace",
    label: "Workspace",
    protected: true,
    subtitle: "Tasks & epistemic notes",
  },
  {
    id: "sources",
    label: "Intel Sources",
    protected: true,
    subtitle: "CTI feed registry (M11)",
  },
  {
    id: "feeds",
    label: "Feed Engine",
    protected: true,
    subtitle: "Ingested items & health (M12)",
  },
  {
    id: "certin",
    label: "CERT-In Center",
    protected: true,
    subtitle: "India CERT advisories (M13)",
  },
  {
    id: "global-feed",
    label: "Global Feed",
    protected: true,
    subtitle: "International CTI stream (M14)",
  },
  {
    id: "search",
    label: "Intel Search",
    protected: true,
    subtitle: "Unified FTS & saved presets (M15)",
  },
  {
    id: "processing",
    label: "Content Processing",
    protected: true,
    subtitle: "Normalize & extract IOCs (M16)",
  },
  {
    id: "correlations",
    label: "Correlations",
    protected: true,
    subtitle: "Dedup & shared signals (M17)",
  },
  {
    id: "bookmarks",
    label: "Bookmarks & Archive",
    protected: true,
    subtitle: "Curated TLP snapshots (M18)",
  },
  {
    id: "iocs",
    label: "IOC Manager",
    protected: true,
    subtitle: "Indicators & safe export (M19)",
  },
  {
    id: "ioc-import",
    label: "Bulk IOC Import",
    protected: true,
    subtitle: "TXT/CSV batch import (M20)",
  },
  {
    id: "ioc-classification",
    label: "IOC Classification",
    protected: true,
    subtitle: "Offline scope & heuristics (M21)",
  },
  {
    id: "enrichment",
    label: "IOC Enrichment",
    protected: true,
    subtitle: "Zero-key passive OSINT (M22)",
  },
  {
    id: "risk-assessment",
    label: "Risk Assessment",
    protected: true,
    subtitle: "Explainable risk & verdicts (M23)",
  },
  {
    id: "threat-actors",
    label: "Threat Actors",
    protected: true,
    subtitle: "Adversary profiles & attribution (M24)",
  },
  {
    id: "malware",
    label: "Malware Intel",
    protected: true,
    subtitle: "Families, behaviours & refs (M25)",
  },
  {
    id: "campaigns",
    label: "Campaigns",
    protected: true,
    subtitle: "Kill-chain timelines & links (M26)",
  },
  {
    id: "vulnerabilities",
    label: "Vulnerabilities",
    protected: true,
    subtitle: "CVE registry, KEV & links (M27)",
  },
  {
    id: "schema",
    label: "Schema & Migrations",
    protected: false,
    subtitle: "ORM models & Alembic chain",
  },
  { id: "auth", label: "Authentication", protected: false, subtitle: "Sign in, bootstrap & session" },
  { id: "users", label: "Users & Roles", protected: true, subtitle: "Org RBAC & RLS controls" },
  { id: "audit", label: "Audit Log", protected: true, subtitle: "Read-only security events" },
  { id: "settings", label: "Settings", protected: true, subtitle: "Theme, TZ & preferences" },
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
  const raw = globalThis.location.hash
    .replace(/^#\/?/, "")
    .split("?")[0]
    .trim()
    .toLowerCase();
  if (
    raw === "status" ||
    raw === "dashboard" ||
    raw === "workspace" ||
    raw === "sources" ||
    raw === "feeds" ||
    raw === "certin" ||
    raw === "global-feed" ||
    raw === "search" ||
    raw === "processing" ||
    raw === "correlations" ||
    raw === "bookmarks" ||
    raw === "iocs" ||
    raw === "ioc-import" ||
    raw === "ioc-classification" ||
    raw === "enrichment" ||
    raw === "risk-assessment" ||
    raw === "threat-actors" ||
    raw === "malware" ||
    raw === "campaigns" ||
    raw === "vulnerabilities" ||
    raw === "schema" ||
    raw === "auth" ||
    raw === "users" ||
    raw === "audit" ||
    raw === "settings"
  ) {
    return raw;
  }
  return "status";
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [density, setDensity] = useState<"default" | "compact">("default");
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
    document.documentElement.setAttribute("data-density", density);
  }, [density]);

  const handlePreferencesApplied = useCallback((prefs: UserPreferences) => {
    setTheme(prefs.theme);
    setDensity(prefs.density);
  }, []);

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
          <span className="module-pill">Phase 3 Active · M01–M27 (v0.2.2)</span>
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
          {route === "dashboard" &&
            (currentUser ? (
              <DashboardView currentUser={currentUser} />
            ) : (
              renderProtectedNotice("Dashboard")
            ))}
          {route === "workspace" &&
            (currentUser ? (
              <WorkspaceView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Workspace")
            ))}
          {route === "sources" &&
            (currentUser ? (
              <SourcesView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Intel Sources")
            ))}
          {route === "feeds" &&
            (currentUser ? (
              <FeedsView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Feed Engine")
            ))}
          {route === "certin" &&
            (currentUser ? (
              <CertInView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("CERT-In Center")
            ))}
          {route === "global-feed" &&
            (currentUser ? (
              <GlobalFeedView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Global Feed")
            ))}
          {route === "search" &&
            (currentUser ? (
              <SearchView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Intel Search")
            ))}
          {route === "processing" &&
            (currentUser ? (
              <ProcessingView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Content Processing")
            ))}
          {route === "correlations" &&
            (currentUser ? (
              <CorrelationView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Correlations")
            ))}
          {route === "bookmarks" &&
            (currentUser ? (
              <BookmarksView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Bookmarks & Archive")
            ))}
          {route === "iocs" &&
            (currentUser ? (
              <IocManagerView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("IOC Manager")
            ))}
          {route === "ioc-import" &&
            (currentUser ? (
              <BulkImportView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Bulk IOC Import")
            ))}
          {route === "ioc-classification" &&
            (currentUser ? (
              <IocClassificationView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("IOC Classification")
            ))}
          {route === "enrichment" &&
            (currentUser ? (
              <EnrichmentView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("IOC Enrichment")
            ))}
          {route === "risk-assessment" &&
            (currentUser ? (
              <RiskAssessmentView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Risk Assessment")
            ))}
          {route === "threat-actors" &&
            (currentUser ? (
              <ThreatActorsView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Threat Actors")
            ))}
          {route === "malware" &&
            (currentUser ? (
              <MalwareView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Malware Intelligence")
            ))}
          {route === "campaigns" &&
            (currentUser ? (
              <CampaignsView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Campaign Intelligence")
            ))}
          {route === "vulnerabilities" &&
            (currentUser ? (
              <VulnerabilitiesView currentUser={currentUser} csrfToken={csrfToken} />
            ) : (
              renderProtectedNotice("Vulnerability Intelligence")
            ))}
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
          {route === "settings" &&
            (currentUser ? (
              <SettingsView
                currentUser={currentUser}
                csrfToken={csrfToken}
                onPreferencesApplied={handlePreferencesApplied}
              />
            ) : (
              renderProtectedNotice("Settings")
            ))}
        </main>

        <footer className="footer-note shell-footer">
          Phase 1 (M01–M10), Phase 2 (M11–M18), &amp; Phase 3 M19–M27 (Vulnerability Intelligence)
          active. MITRE ATT&amp;CK Mapping (M28+) remains paused awaiting owner review.
        </footer>
      </div>
    </div>
  );
}
