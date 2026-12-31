import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BookText, GitFork, LayoutDashboard, PanelLeftClose, PanelLeftOpen, Radar, UserCheck, Workflow } from "lucide-react";

function IconCollectionDuotone({ size = 17 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <ellipse cx="12" cy="5.5" rx="7.5" ry="3" fill="#94A3B8" fillOpacity="0.32" stroke="#CBD5E1" strokeWidth="1.6" />
      <path d="M4.5 5.5V12C4.5 13.66 7.86 15 12 15C16.14 15 19.5 13.66 19.5 12V5.5" fill="#10B981" fillOpacity="0.22" stroke="#10B981" strokeWidth="1.6" />
      <path d="M4.5 12V18.5C4.5 20.16 7.86 21.5 12 21.5C16.14 21.5 19.5 20.16 19.5 18.5V12" fill="#10B981" fillOpacity="0.16" stroke="#CBD5E1" strokeWidth="1.6" />
    </svg>
  );
}

function IconAdminDuotone({ size = 17 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2.5L4.5 5.8V11.5C4.5 16.4 7.7 20.6 12 22C16.3 20.6 19.5 16.4 19.5 11.5V5.8L12 2.5Z" fill="#94A3B8" fillOpacity="0.28" stroke="#CBD5E1" strokeWidth="1.6" strokeLinejoin="round" />
      <circle cx="15.5" cy="15.5" r="3.4" fill="#0B1220" stroke="#10B981" strokeWidth="1.7" />
      <circle cx="15.5" cy="15.5" r="1.2" fill="#10B981" />
    </svg>
  );
}
import { CommandPalette, type PaletteCommand } from "../components/ui/CommandPalette";
import { FloatingAiDock } from "../components/ui/FloatingAiDock";
import {
  IconActivity,
  IconAlertTriangle,
  IconBookmark,
  IconBug,
  IconChevron,
  IconClose,
  IconCrosshair,
  IconDatabase,
  IconGlobe,
  IconLayers,
  IconLock,
  IconMenu,
  IconMoon,
  IconRss,
  IconSearch,
  IconSettings,
  IconShield,
  IconSnow,
  IconSun,
  IconUpload,
  IconUsers,
  IconWorkspace,
} from "../components/ui/Icons";
import {
  SnowCanvas,
  type BackgroundEffect,
  type ReducedMotionOverride,
} from "../components/ui/SnowCanvas";
import { AppFooter } from "../components/AppFooter";
import { LoadingSkeleton } from "../components/ui/StateViews";
import { AuthPanel } from "../features/auth/AuthPanel";
import { AuthOpsPanel } from "../features/auth/AuthOpsPanel";
import { fetchAuthStatus, submitLogout } from "../features/auth/authApi";
import type { AuthUser } from "../features/auth/types";
import type { BrandConfig, UserPreferences } from "../features/settings/SettingsView";
import { SystemStatusPanel } from "../features/system-status/SystemStatusPanel";
import { getFrontendEnv } from "../lib/env";

// Route-level code splitting for secondary feature modules
const AboutUsView = lazy(() =>
  import("../features/about/AboutUsView").then((m) => ({ default: m.AboutUsView }))
);
const AuditLogView = lazy(() =>
  import("../features/audit/AuditLogView").then((m) => ({ default: m.AuditLogView }))
);
const BookmarksView = lazy(() =>
  import("../features/bookmarks/BookmarksView").then((m) => ({ default: m.BookmarksView }))
);
const CampaignsView = lazy(() =>
  import("../features/campaigns/CampaignsView").then((m) => ({ default: m.CampaignsView }))
);
const CertInView = lazy(() =>
  import("../features/certin/CertInView").then((m) => ({ default: m.CertInView }))
);
const CorrelationView = lazy(() =>
  import("../features/correlation/CorrelationView").then((m) => ({ default: m.CorrelationView }))
);
const DashboardView = lazy(() =>
  import("../features/dashboard/DashboardView").then((m) => ({ default: m.DashboardView }))
);
const EnrichmentView = lazy(() =>
  import("../features/enrichment/EnrichmentView").then((m) => ({ default: m.EnrichmentView }))
);
const FeedsView = lazy(() =>
  import("../features/feeds/FeedsView").then((m) => ({ default: m.FeedsView }))
);
const GlobalFeedView = lazy(() =>
  import("../features/global-feed/GlobalFeedView").then((m) => ({ default: m.GlobalFeedView }))
);
const RequirementsView = lazy(() =>
  import("../features/requirements/RequirementsView").then((m) => ({ default: m.RequirementsView }))
);
const PlaybooksView = lazy(() =>
  import("../features/playbooks/PlaybooksView").then((m) => ({ default: m.PlaybooksView }))
);
const AssetsView = lazy(() =>
  import("../features/assets/AssetsView").then((m) => ({ default: m.AssetsView }))
);
const HandoversView = lazy(() =>
  import("../features/handovers/HandoversView").then((m) => ({ default: m.HandoversView }))
);

const HuntingV2Panel = lazy(() =>
  import("../features/hunting/HuntingV2Panel").then((m) => ({ default: m.HuntingV2Panel }))
);
const HuntingRoomView = lazy(() =>
  import("../features/hunting/HuntingRoomView").then((m) => ({ default: m.HuntingRoomView }))
);
const IocClassificationView = lazy(() =>
  import("../features/ioc-classification/IocClassificationView").then((m) => ({
    default: m.IocClassificationView,
  }))
);
const BulkImportView = lazy(() =>
  import("../features/ioc-imports/BulkImportView").then((m) => ({ default: m.BulkImportView }))
);
const IocManagerView = lazy(() =>
  import("../features/iocs/IocManagerView").then((m) => ({ default: m.IocManagerView }))
);
const MalwareView = lazy(() =>
  import("../features/malware/MalwareView").then((m) => ({ default: m.MalwareView }))
);
const MitreExplorerView = lazy(() =>
  import("../features/mitre/MitreExplorerView").then((m) => ({ default: m.MitreExplorerView }))
);
const ThreatCorrelationView = lazy(() =>
  import("../features/threat-correlation/ThreatCorrelationView").then((m) => ({
    default: m.ThreatCorrelationView,
  }))
);
const AiAssistantView = lazy(() =>
  import("../features/ai-assistant/AiAssistantView").then((m) => ({
    default: m.AiAssistantView,
  }))
);
const StixTaxiiView = lazy(() =>
  import("../features/stix-taxii/StixTaxiiView").then((m) => ({
    default: m.StixTaxiiView,
  }))
);
const AnalyticsView = lazy(() =>
  import("../features/analytics/AnalyticsView").then((m) => ({
    default: m.AnalyticsView,
  }))
);
const NotificationsView = lazy(() =>
  import("../features/notifications/NotificationsView").then((m) => ({
    default: m.NotificationsView,
  }))
);
const DetectionsView = lazy(() =>
  import("../features/detections/DetectionsView").then((m) => ({
    default: m.DetectionsView,
  }))
);
const ProcessingView = lazy(() =>
  import("../features/processing/ProcessingView").then((m) => ({ default: m.ProcessingView }))
);
const TopicRecommenderView = lazy(() =>
  import("../features/recommendations/TopicRecommenderView").then((m) => ({
    default: m.TopicRecommenderView,
  }))
);
const ReportsView = lazy(() =>
  import("../features/reports/ReportsView").then((m) => ({ default: m.ReportsView }))
);
const WorkbenchView = lazy(() =>
  import("../features/reports/WorkbenchView").then((m) => ({ default: m.WorkbenchView }))
);
const RiskAssessmentView = lazy(() =>
  import("../features/risk-assessment/RiskAssessmentView").then((m) => ({
    default: m.RiskAssessmentView,
  }))
);
const SchemaInspectorPanel = lazy(() =>
  import("../features/schema-inspector/SchemaInspectorPanel").then((m) => ({
    default: m.SchemaInspectorPanel,
  }))
);
const SearchView = lazy(() =>
  import("../features/search/SearchView").then((m) => ({ default: m.SearchView }))
);
const SettingsView = lazy(() =>
  import("../features/settings/SettingsView").then((m) => ({ default: m.SettingsView }))
);
const SourcesView = lazy(() =>
  import("../features/sources/SourcesView").then((m) => ({ default: m.SourcesView }))
);
const ThreatActorsView = lazy(() =>
  import("../features/threat-actors/ThreatActorsView").then((m) => ({
    default: m.ThreatActorsView,
  }))
);
const UsersManagementView = lazy(() =>
  import("../features/users/UsersManagementView").then((m) => ({ default: m.UsersManagementView }))
);
const VulnerabilitiesView = lazy(() =>
  import("../features/vulnerabilities/VulnerabilitiesView").then((m) => ({
    default: m.VulnerabilitiesView,
  }))
);
const WorkspaceView = lazy(() =>
  import("../features/workspace/WorkspaceView").then((m) => ({ default: m.WorkspaceView }))
);

type ThemeMode = "dark" | "light";
type NavGroupId = "Command" | "Collection" | "Analysis" | "Hunting" | "Reporting" | "System";
type RouteId =
  | "status"
  | "dashboard"
  | "recommendations"
  | "workspace"
  | "sources"
  | "feeds"
  | "certin"
  | "global-feed"
  | "india-feed"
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
  | "mitre"
  | "threat-correlation"
  | "ai-assistant"
  | "stix-taxii"
  | "analytics"
  | "notifications"
  | "detections"
  | "hunting-room"
  | "requirements"
  | "playbooks"
  | "assets"
  | "handovers"
  | "reports"
  | "workbench"
  | "schema"
  | "auth"
  | "users"
  | "audit"
  | "settings"
  | "about";

interface NavItem {
  id: RouteId;
  group: NavGroupId;
  label: string;
  protected: boolean;
  subtitle: string;
  icon: React.ComponentType<{ size?: number }>;
  adminOnly?: boolean;
}

const THEME_STORAGE_KEY = "threatnex-theme";
const NAV_GROUP_ORDER: NavGroupId[] = [
  "Command",
  "Collection",
  "Analysis",
  "Hunting",
  "Reporting",
  "System",
];

const NAV_ITEMS: NavItem[] = [
  // Command
  {
    id: "dashboard",
    group: "Command",
    label: "Dashboard",
    protected: true,
    subtitle: "Org KPIs & activity",
    icon: LayoutDashboard,
  },
  {
    id: "recommendations",
    group: "Command",
    label: "Topic Recommender",
    protected: true,
    subtitle: "Deterministic CTI leads",
    icon: IconCrosshair,
  },
  {
    id: "workspace",
    group: "Command",
    label: "Workspace",
    protected: true,
    subtitle: "Tasks & epistemic notes",
    icon: IconWorkspace,
  },
  // Collection
  {
    id: "sources",
    group: "Collection",
    label: "Intel Sources",
    protected: true,
    subtitle: "CTI feed registry",
    icon: IconRss,
  },
  {
    id: "feeds",
    group: "Collection",
    label: "Feed Engine",
    protected: true,
    subtitle: "Ingested items & health",
    icon: IconActivity,
  },
  {
    id: "global-feed",
    group: "Collection",
    label: "Global Feed",
    protected: true,
    subtitle: "International CTI stream",
    icon: IconGlobe,
  },
  {
    id: "india-feed",
    group: "Collection",
    label: "India Feed",
    protected: true,
    subtitle: "India-targeted & regional CTI",
    icon: IconGlobe,
  },
  {
    id: "certin",
    group: "Collection",
    label: "Advisories",
    protected: true,
    subtitle: "CERT-In & official security advisories",
    icon: IconShield,
  },
  {
    id: "search",
    group: "Collection",
    label: "Intel Search",
    protected: true,
    subtitle: "Unified FTS & saved presets",
    icon: IconSearch,
  },
  {
    id: "processing",
    group: "Collection",
    label: "Content Processing",
    protected: true,
    subtitle: "Normalize & extract IOCs",
    icon: IconLayers,
  },
  {
    id: "correlations",
    group: "Collection",
    label: "Correlations",
    protected: true,
    subtitle: "Dedup & shared signals",
    icon: IconLayers,
  },
  {
    id: "bookmarks",
    group: "Collection",
    label: "Bookmarks & Archive",
    protected: true,
    subtitle: "Curated TLP snapshots",
    icon: IconBookmark,
  },
  // Analysis
  {
    id: "iocs",
    group: "Analysis",
    label: "IOC Manager",
    protected: true,
    subtitle: "Indicators & safe export",
    icon: IconCrosshair,
  },
  {
    id: "ioc-import",
    group: "Analysis",
    label: "Bulk IOC Import",
    protected: true,
    subtitle: "TXT/CSV batch import",
    icon: IconUpload,
  },
  {
    id: "ioc-classification",
    group: "Analysis",
    label: "IOC Classification",
    protected: true,
    subtitle: "Offline scope & heuristics",
    icon: IconShield,
  },
  {
    id: "enrichment",
    group: "Analysis",
    label: "IOC Enrichment",
    protected: true,
    subtitle: "Zero-key passive OSINT",
    icon: IconGlobe,
  },
  {
    id: "risk-assessment",
    group: "Analysis",
    label: "Risk Assessment",
    protected: true,
    subtitle: "Explainable risk & verdicts",
    icon: IconAlertTriangle,
  },
  {
    id: "threat-actors",
    group: "Analysis",
    label: "Threat Actors",
    protected: true,
    subtitle: "Adversary profiles & attribution",
    icon: IconUsers,
  },
  {
    id: "malware",
    group: "Analysis",
    label: "Malware Intel",
    protected: true,
    subtitle: "Families, behaviours & refs",
    icon: IconBug,
  },
  {
    id: "campaigns",
    group: "Analysis",
    label: "Campaigns",
    protected: true,
    subtitle: "Kill-chain timelines & links",
    icon: IconLayers,
  },
  {
    id: "vulnerabilities",
    group: "Analysis",
    label: "Vulnerabilities",
    protected: true,
    subtitle: "CVE registry, KEV & links",
    icon: IconAlertTriangle,
  },
  {
    id: "mitre",
    group: "Analysis",
    label: "MITRE ATT&CK",
    protected: true,
    subtitle: "v20.1 matrix & mappings",
    icon: IconShield,
  },
  {
    id: "threat-correlation",
    group: "Analysis",
    label: "Threat Correlation",
    protected: true,
    subtitle: "Cross-entity links & graph",
    icon: IconLayers,
  },
  {
    id: "ai-assistant",
    group: "Analysis",
    label: "AI Research Assistant",
    protected: true,
    subtitle: "Offline & local LLM drafts",
    icon: IconCrosshair,
  },
  {
    id: "stix-taxii",
    group: "Collection",
    label: "STIX & TAXII",
    protected: true,
    subtitle: "STIX 2.1 bundles & TAXII 2.1",
    icon: IconGlobe,
  },
  {
    id: "analytics",
    group: "Reporting",
    label: "Analytics",
    protected: true,
    subtitle: "Trends, reliability & CSV",
    icon: IconActivity,
  },
  {
    id: "notifications",
    group: "System",
    label: "Notifications",
    protected: true,
    subtitle: "Alert rules & webhooks",
    icon: IconAlertTriangle,
  },
  // Hunting
  {
    id: "hunting-room",
    group: "Hunting",
    label: "Threat Hunting Room",
    protected: true,
    subtitle: "Graph, pivots & replay",
    icon: IconCrosshair,
  },
  { id: "requirements", label: "PIR / RFI", subtitle: "Requirements tracker", group: "Analysis", icon: IconCrosshair , protected: true },
  { id: "playbooks", label: "Playbooks", subtitle: "Guided triage runs", group: "Analysis", icon: IconLayers , protected: true },
  { id: "assets", label: "Asset Watchlist", subtitle: "Crown-jewel matching", group: "Analysis", icon: IconShield , protected: true },
  { id: "handovers", label: "Shift Handover", subtitle: "Sitrep sign-off log", group: "Command", icon: IconWorkspace , protected: true },
  {
    id: "detections",
    group: "Hunting",
    label: "Detection Rules",
    protected: true,
    subtitle: "YARA, Sigma, Snort & KQL",
    icon: IconShield,
  },
  // Reporting
  {
    id: "reports",
    group: "Reporting",
    label: "Report Studio",
    protected: true,
    subtitle: "Templates & DOCX/PDF/HTML exports",
    icon: IconWorkspace,
  },
  // System
  {
    id: "status",
    group: "System",
    label: "System Status",
    protected: false,
    subtitle: "Live backend & DB probes",
    icon: IconActivity,
  },
  {
    id: "schema",
    group: "System",
    label: "Schema & Migrations",
    protected: false,
    subtitle: "ORM models & Alembic chain",
    icon: IconDatabase,
  },
  {
    id: "auth",
    group: "System",
    label: "Authentication",
    protected: false,
    subtitle: "Sign in, bootstrap & session",
    icon: IconLock,
  },
  {
    id: "users",
    group: "System",
    label: "Users & Roles",
    protected: true,
    subtitle: "Org RBAC & RLS controls",
    icon: IconUsers,
  },
  {
    id: "audit",
    group: "System",
    label: "Audit Log",
    protected: true,
    subtitle: "Read-only security events",
    icon: IconShield,
  },
  {
    id: "settings",
    group: "System",
    label: "Settings",
    protected: true,
    subtitle: "Theme, TZ & motion",
    icon: IconSettings,
  },
];

const ROUTE_IDS = new Set<string>([...NAV_ITEMS.map((item) => item.id), "about", "workbench"]);

function parseWorkbenchSubViewFromHash(): {
  subView: "library" | "new" | "drafts" | "templates" | "report" | "exports";
  reportId: string | null;
} {
  const raw = globalThis.location.hash.replace(/^#\/?/, "").split("?")[0].trim();
  const parts = raw.split("/").filter(Boolean);
  if (parts[0]?.toLowerCase() !== "workbench") {
    return { subView: "library", reportId: null };
  }
  const seg = parts[1]?.toLowerCase();
  if (seg === "reports" && parts[2]) {
    return { subView: "report", reportId: parts[2] };
  }
  if (seg === "new" || seg === "drafts" || seg === "templates" || seg === "exports") {
    return { subView: seg, reportId: null };
  }
  return { subView: "library", reportId: null };
}

function getInitialTheme(): ThemeMode {
  try {
    const stored = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    if (stored === "dark" || stored === "light") {
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  return "light";
}

function parseRouteFromHash(): RouteId {
  const raw = globalThis.location.hash
    .replace(/^#\/?/, "")
    .split("?")[0]
    .trim()
    .toLowerCase();
  if (raw === "workbench" || raw.startsWith("workbench/")) {
    return "workbench";
  }
  if (ROUTE_IDS.has(raw)) {
    return raw as RouteId;
  }
  return "status";
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [density, setDensity] = useState<"default" | "compact">("default");
  const [backgroundEffect, setBackgroundEffect] = useState<BackgroundEffect>("none");
  const [motionOverride, setMotionOverride] = useState<ReducedMotionOverride>("system");
  const [brandConfig, setBrandConfig] = useState<BrandConfig>({
    showLogo: true,
    brandName: "THREATNEX",
    customLogoUrl: "",
  });
  const [route, setRoute] = useState<RouteId>(parseRouteFromHash);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [expandedGroup, setExpandedGroup] = useState<NavGroupId | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const sidebarRef = useRef<HTMLElement | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const profileMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!profileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setProfileMenuOpen(false);
    };
    const onPointerDown = (e: MouseEvent) => {
      if (profileMenuRef.current && !profileMenuRef.current.contains(e.target as Node)) {
        setProfileMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, [profileMenuOpen]);

  const handleAuthChange = useCallback((user: AuthUser | null, token: string | null) => {
    setCurrentUser(user);
    setCsrfToken(token);
    if (user) {
      setRoute((prev) => {
        if (prev === "auth") {
          if (globalThis.location.hash !== "#/dashboard") {
            globalThis.location.hash = "#/dashboard";
          }
          return "dashboard";
        }
        return prev;
      });
    }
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
    setBackgroundEffect(prefs.background_effect ?? "none");
    setMotionOverride(prefs.reduced_motion_override ?? "system");
  }, []);

  useEffect(() => {
    const onHashChange = () => setRoute(parseRouteFromHash());
    globalThis.addEventListener("hashchange", onHashChange);
    return () => globalThis.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if (event.key === "Escape") {
        setDrawerOpen(false);
        setPaletteOpen(false);
      }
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

  // Hydrate user preferences (including motion/snow) once authenticated.
  useEffect(() => {
    if (!currentUser) {
      setBackgroundEffect("none");
      setMotionOverride("system");
      return;
    }
    let active = true;
    const { apiBaseUrl } = getFrontendEnv();
    globalThis
      .fetch(`${apiBaseUrl}/settings/me`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
      })
      .then((resp) => (resp.ok ? (resp.json() as Promise<UserPreferences>) : null))
      .then((prefs) => {
        if (!active || !prefs) return;
        setTheme(prefs.theme);
        setDensity(prefs.density);
        setBackgroundEffect(prefs.background_effect ?? "none");
        setMotionOverride(prefs.reduced_motion_override ?? "system");
      })
      .catch(() => {
        // Non-blocking fallback to defaults when settings endpoint is unavailable.
      });
    return () => {
      active = false;
    };
  }, [currentUser]);

  const navigate = useCallback((nextRoute: RouteId) => {
    setRoute(nextRoute);
    setDrawerOpen(false);
    if (nextRoute === "hunting-room") {
      setSidebarCollapsed(true);
    }
    if (globalThis.location.hash !== `#/${nextRoute}`) {
      globalThis.location.hash = `#/${nextRoute}`;
    }
  }, []);

  useEffect(() => {
    if (currentUser && route === "auth") {
      navigate("dashboard");
    }
  }, [currentUser, route, navigate]);

  const handleToggleSnow = useCallback(() => {
    const next: BackgroundEffect = backgroundEffect === "snow" ? "none" : "snow";
    setBackgroundEffect(next);
    if (currentUser && csrfToken) {
      const { apiBaseUrl } = getFrontendEnv();
      void globalThis
        .fetch(`${apiBaseUrl}/settings/me`, {
          method: "PATCH",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          credentials: "include",
          body: JSON.stringify({ background_effect: next }),
        })
        .catch(() => {
          // Keep in-memory state responsive if offline.
        });
    }
  }, [backgroundEffect, currentUser, csrfToken]);

  const handleToggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  const handleTopbarLogout = async () => {
    if (!csrfToken) return;
    setLoggingOut(true);
    try {
      await submitLogout(csrfToken);
      setCurrentUser(null);
      setCsrfToken(null);
      setBackgroundEffect("none");
      navigate("auth");
    } finally {
      setLoggingOut(false);
    }
  };

  const activeNav =
    route === "about"
      ? {
          id: "about" as RouteId,
          group: "Info" as const,
          label: "About Us",
          protected: false,
          subtitle: "Workflow, disclaimer & News/Media hub",
          icon: IconShield,
        }
      : (NAV_ITEMS.find((item) => item.id === route) ?? NAV_ITEMS[0]);

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const routeCmds: PaletteCommand[] = [
      ...NAV_ITEMS.map((item) => ({
        id: `route-${item.id}`,
        label: item.label,
        subtitle: item.subtitle,
        group: item.group,
        onSelect: () => navigate(item.id),
      })),
      {
        id: "route-about",
        label: "About Us & News/Media",
        subtitle: "CTI workflow, platform support, disclaimer & media hub",
        group: "Info",
        onSelect: () => navigate("about"),
      },
    ];
    const actionCmds: PaletteCommand[] = [
      {
        id: "action-toggle-theme",
        label: `Switch to ${theme === "dark" ? "Light" : "Dark"} Mode`,
        subtitle: "Toggle CTI Ops Center / Daylight theme",
        group: "Action",
        onSelect: handleToggleTheme,
      },
      {
        id: "action-toggle-snow",
        label: backgroundEffect === "snow" ? "Mute Ambient Snow" : "Enable Subtle Snow",
        subtitle: "Low-resource optional canvas effect",
        group: "Action",
        onSelect: handleToggleSnow,
      },
    ];
    return [...routeCmds, ...actionCmds];
  }, [navigate, theme, backgroundEffect, handleToggleTheme, handleToggleSnow]);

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

  if (route === "auth" && !currentUser) {
    return (
      <div
        data-testid="auth-fullscreen-shell"
        className="auth-fullscreen-shell"
      >
        <div className="auth-split-left">
          <header className="auth-split-brand" style={{ flexDirection: "row", alignItems: "center", gap: "1rem" }}>
            <img
              src="/threatnex-crest.svg"
              alt="THREATNEX Crest"
              width={64}
              height={64}
              style={{ flexShrink: 0, display: "block" }}
            />
            <div style={{ display: "flex", flexDirection: "column", gap: "3px" }}>
              <strong style={{ fontSize: "1.85rem", fontWeight: 800, letterSpacing: "0.06em", lineHeight: 1.05 }}>
                <span style={{ color: "#F1F5F9" }}>THREAT</span>
                <span style={{ color: "#10B981" }}>NEX</span>
              </strong>
              <span style={{ fontSize: "0.82rem", color: "#94A3B8" }}>Cyber Threat Intelligence Operations Platform</span>
            </div>
          </header>
          <AuthPanel onAuthChange={handleAuthChange} />
        </div>
        <div className="auth-split-right" style={{ padding: 0 }}>
          <AuthOpsPanel />
        </div>
      </div>
    );
  }

  return (
    <>
      <SnowCanvas
        backgroundEffect={backgroundEffect}
        reducedMotionOverride={motionOverride}
        theme={theme}
        showWatermark={brandConfig.showLogo}
        brandLabel={brandConfig.brandName.trim() || "THREATNEX"}
      />

      <CommandPalette
        open={paletteOpen}
        commands={paletteCommands}
        onClose={() => setPaletteOpen(false)}
      />

      <div className={`app-shell ${sidebarCollapsed ? "app-shell-collapsed" : ""}`}>
        {drawerOpen && (
          <div
            className="drawer-backdrop"
            role="presentation"
            onClick={() => setDrawerOpen(false)}
          />
        )}

        <aside
          ref={sidebarRef}
          className={`shell-sidebar ${drawerOpen ? "shell-sidebar-open" : ""}`}
          aria-label="Primary navigation"
        >
          <div className="sidebar-brand" style={{ display: "flex", flexDirection: sidebarCollapsed ? "column" : "row", alignItems: "center", justifyContent: sidebarCollapsed ? "center" : "space-between", gap: sidebarCollapsed ? "0.6rem" : "0.5rem" }}>
            <div className="brand-mark-row">
              {brandConfig.showLogo && (
                <span style={{ color: "var(--accent)", display: "inline-flex" }}>
                  {brandConfig.customLogoUrl.trim() && /^https?:\/\//i.test(brandConfig.customLogoUrl.trim()) ? (
                    <img
                      src={brandConfig.customLogoUrl.trim()}
                      alt={brandConfig.brandName.trim() || "THREATNEX"}
                      style={{ width: sidebarCollapsed ? 32 : 42, height: sidebarCollapsed ? 32 : 42, objectFit: "contain", borderRadius: 6 }}
                    />
                  ) : (
                    <img
                      src="/threatnex-crest.svg"
                      alt="THREATNEX"
                      style={{ width: sidebarCollapsed ? 32 : 42, height: sidebarCollapsed ? 32 : 42, objectFit: "contain", display: "block" }}
                    />
                  )}
                </span>
              )}
              {!sidebarCollapsed && (
                <div>
                  <h1 className="brand-title brand-title-sm" style={{ letterSpacing: "0.05em", fontWeight: 800 }}>
                    {(brandConfig.brandName.trim() || "THREATNEX").toUpperCase() === "THREATNEX" ? (
                      <>
                        <span style={{ color: "#F1F5F9" }}>THREAT</span>
                        <span style={{ color: "#10B981" }}>NEX</span>
                      </>
                    ) : (
                      brandConfig.brandName.trim()
                    )}
                  </h1>
                  <p className="brand-tagline brand-tagline-sm">
                    Investigate. Correlate. Hunt. Understand.
                  </p>
                </div>
              )}
            </div>
            <button
              type="button"
              className="desktop-only-btn"
              onClick={() => setSidebarCollapsed((prev) => !prev)}
              aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
              style={{
                width: "36px",
                height: "36px",
                minWidth: "36px",
                minHeight: "36px",
                padding: 0,
                borderRadius: "9px",
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center",
                border: "1px solid rgba(148, 163, 184, 0.28)",
                background: "rgba(15, 23, 42, 0.9)",
                color: "#e2e8f0",
                flexShrink: 0,
                cursor: "pointer",
                transition: "border-color 0.15s ease, color 0.15s ease, background 0.15s ease",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.borderColor = "rgba(16, 185, 129, 0.65)";
                e.currentTarget.style.color = "#34d399";
                e.currentTarget.style.background = "rgba(16, 185, 129, 0.12)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.borderColor = "rgba(148, 163, 184, 0.28)";
                e.currentTarget.style.color = "#e2e8f0";
                e.currentTarget.style.background = "rgba(15, 23, 42, 0.9)";
              }}
            >
              {sidebarCollapsed ? (
                <PanelLeftOpen size={20} strokeWidth={2} style={{ width: 20, height: 20, flexShrink: 0 }} />
              ) : (
                <PanelLeftClose size={20} strokeWidth={2} style={{ width: 20, height: 20, flexShrink: 0 }} />
              )}
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact mobile-only-btn"
              onClick={() => setDrawerOpen(false)}
              aria-label="Close navigation menu"
            >
              <IconClose size={14} />
              Close
            </button>
          </div>

          <nav className="sidebar-nav" aria-label="Module navigation">
            {(() => {
              const dashItem = NAV_ITEMS.find((i) => i.id === "dashboard");
              if (!dashItem) return null;
              const DashIcon = dashItem.icon;
              const isDashActive = route === "dashboard";
              return (
                <div className="sidebar-section">
                  {!sidebarCollapsed && <div className="sidebar-group-heading">Overview</div>}
                  <button
                    type="button"
                    data-nav-accent="dashboard"
                    className={`sidebar-nav-btn ${isDashActive ? "sidebar-nav-btn-active" : ""}`}
                    aria-current={isDashActive ? "page" : undefined}
                    title="Dashboard"
                    onClick={() => { navigate("dashboard"); setDrawerOpen(false); }}
                  >
                    <DashIcon size={15} />
                    {!sidebarCollapsed && <span>Dashboard</span>}
                  </button>
                </div>
              );
            })()}

            {NAV_GROUP_ORDER.map((groupName) => {
              const items = NAV_ITEMS.filter(
                (i) => i.group === groupName && i.id !== "dashboard" && !(currentUser && i.id === "auth")
              );
              if (items.length === 0) return null;
              const displayLabel =
                groupName === "Command"
                  ? "Operations"
                  : groupName === "System"
                    ? "Admin"
                    : groupName;
              const GROUP_ICON_MAP = {
                Command: Workflow,
                Collection: IconCollectionDuotone,
                Analysis: GitFork,
                Hunting: Radar,
                Reporting: BookText,
                System: IconAdminDuotone,
              } as const;
              const GroupIcon = GROUP_ICON_MAP[groupName];
              const groupActive = items.some((i) => i.id === route);
              const isExpanded = expandedGroup === groupName;
              return (
                <div
                  key={groupName}
                  data-nav-accent={displayLabel.toLowerCase()}
                  className="sidebar-section"
                  role="group"
                  aria-label={displayLabel}
                >
                  <button
                    type="button"
                    className={`sidebar-accordion-trigger ${groupActive ? "sidebar-accordion-trigger-active" : ""}`}
                    aria-expanded={isExpanded}
                    title={sidebarCollapsed ? displayLabel : undefined}
                    onClick={() => {
                      if (sidebarCollapsed && items.length > 0) {
                        navigate(items[0].id);
                        setDrawerOpen(false);
                        return;
                      }
                      setExpandedGroup((cur) => (cur === groupName ? null : groupName));
                    }}
                  >
                    <span className="nav-item-label-inner">
                      <GroupIcon size={15} />
                      {!sidebarCollapsed && <span>{displayLabel}</span>}
                    </span>
                    {!sidebarCollapsed && <IconChevron open={isExpanded} size={12} />}
                  </button>
                  {isExpanded && !sidebarCollapsed && (
                    <div className="sidebar-nav-list sidebar-accordion-body">
                      {items.map((item) => {
                        const active = route === item.id;
                        const Icon = item.icon;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            className={`sidebar-nav-btn sidebar-nav-subitem ${active ? "sidebar-nav-btn-active" : ""}`}
                            aria-current={active ? "page" : undefined}
                            onClick={() => navigate(item.id)}
                          >
                            <Icon size={14} />
                            <span className="sidebar-nav-label">{item.label}</span>
                            {item.protected && !currentUser && (
                              <span className="tiny-pill tiny-pill-muted">Locked</span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </nav>
        </aside>

        <div className="shell-main">
          <header className="shell-topbar">
            <div className="topbar-left">
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact mobile-only-btn"
                onClick={() => setDrawerOpen(true)}
                aria-label="Open navigation menu"
              >
                <IconMenu size={15} />
                Menu
              </button>
              <div>
                {route !== "dashboard" && (
                  <div className="topbar-breadcrumb">
                    {activeNav.group} / {activeNav.label}
                  </div>
                )}
                <div className="topbar-title">{activeNav.label}</div>
                <div className="topbar-sub">{activeNav.subtitle}</div>
              </div>
            </div>

            <div className="topbar-right">
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact topbar-search-trigger"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open global search"
                style={{
                  minWidth: "196px",
                  justifyContent: "space-between",
                  padding: "0.35rem 0.65rem",
                  gap: "0.75rem",
                }}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: "0.45rem", color: "var(--tnx-text-muted, #94a3b8)" }}>
                  <IconSearch size={14} />
                  <span>Search IOCs, CVEs...</span>
                </span>
                <span className="cmd-kbd">Ctrl+K</span>
              </button>

              <button
                type="button"
                className={`action-btn action-btn-secondary action-btn-compact ${
                  backgroundEffect === "snow" ? "action-btn-active" : ""
                }`}
                onClick={handleToggleSnow}
                aria-pressed={backgroundEffect !== "none"}
                aria-label={
                  backgroundEffect === "snow" ? "Disable ambient snow" : "Enable ambient snow"
                }
                title={backgroundEffect === "snow" ? "Snow: On (click to change)" : backgroundEffect === "spiral" ? "Spiral: On (click to mute)" : "Ambient FX: Off (click for Snow)"}
                style={{ width: "34px", height: "34px", padding: 0, justifyContent: "center" }}
              >
                <IconSnow size={15} />
              </button>

              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={handleToggleTheme}
                aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
                style={{ width: "34px", height: "34px", padding: 0, justifyContent: "center" }}
              >
                {theme === "dark" ? <IconSun size={15} /> : <IconMoon size={15} />}
              </button>

              {currentUser && (
                <div ref={profileMenuRef} style={{ position: "relative" }}>
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    aria-expanded={profileMenuOpen}
                    aria-haspopup="menu"
                    aria-label={`User menu for ${currentUser.email}`}
                    onClick={() => setProfileMenuOpen((open) => !open)}
                    style={{ display: "inline-flex", alignItems: "center", gap: "0.55rem", padding: "0.28rem 0.7rem 0.28rem 0.35rem" }}
                  >
                    <span
                      aria-hidden="true"
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        justifyContent: "center",
                        width: "30px",
                        height: "30px",
                        borderRadius: "9999px",
                        background: "rgba(20, 184, 166, 0.18)",
                        color: "var(--tnx-brand-accent, #14b8a6)",
                        border: "1.5px solid rgba(20, 184, 166, 0.55)",
                        fontWeight: 700,
                      }}
                    >
                      <UserCheck size={15} />
                    </span>
                    <span>
                      {currentUser.role
                        ? currentUser.role.charAt(0).toUpperCase() + currentUser.role.slice(1)
                        : "User"}{" "}
                      ▾
                    </span>
                  </button>
                  {profileMenuOpen && (
                    <div
                      role="menu"
                      style={{
                        position: "absolute",
                        right: 0,
                        top: "calc(100% + 6px)",
                        minWidth: "220px",
                        zIndex: 9000,
                        padding: "0.75rem",
                        borderRadius: "10px",
                        background: theme === "dark" ? "#1E293B" : "#FFFFFF",
                        color: theme === "dark" ? "#F8FAFC" : "#0F172A",
                        border: theme === "dark" ? "1px solid #334155" : "1px solid #CBD5E1",
                        boxShadow: "0 16px 36px rgba(15, 23, 42, 0.28)",
                        display: "flex",
                        flexDirection: "column",
                        gap: "0.5rem",
                      }}
                    >
                      <div style={{ display: "flex", flexDirection: "column", gap: "0.2rem" }}>
                        <span className="mono-strong" style={{ fontSize: "0.82rem", wordBreak: "break-all" }}>
                          {currentUser.email}
                        </span>
                        {currentUser.role && (
                          <span className="tiny-pill" style={{ width: "fit-content" }}>
                            {currentUser.role}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        role="menuitem"
                        className="action-btn action-btn-compact"
                        style={{
                          width: "100%",
                          background: "#0D9488",
                          color: "#FFFFFF",
                          borderColor: "#0F766E",
                        }}
                        onClick={() => {
                          setProfileMenuOpen(false);
                          void handleTopbarLogout();
                        }}
                        disabled={loggingOut}
                      >
                        {loggingOut ? "Signing Out..." : "Sign Out"}
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </header>

          <main className="shell-content">
            <Suspense fallback={<LoadingSkeleton rows={4} label="Loading module view..." />}>
              {route === "status" && <SystemStatusPanel />}
              {route === "about" && <AboutUsView />}
              {route === "dashboard" &&
                (currentUser ? (
                  <DashboardView
                    currentUser={currentUser}
                    onNavigate={(r) => navigate(r as RouteId)}
                  />
                ) : (
                  renderProtectedNotice("Dashboard")
                ))}
              {route === "recommendations" &&
                (currentUser ? (
                  <TopicRecommenderView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("Topic Recommender")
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
                  <GlobalFeedView currentUser={currentUser} csrfToken={csrfToken} mode="global" />
                ) : (
                  renderProtectedNotice("Global Feed")
                ))}
              {route === "india-feed" &&
                (currentUser ? (
                  <GlobalFeedView currentUser={currentUser} csrfToken={csrfToken} mode="india" />
                ) : (
                  renderProtectedNotice("India Feed")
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
              {route === "mitre" &&
                (currentUser ? (
                  <MitreExplorerView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("MITRE ATT&CK Explorer")
                ))}
              {route === "threat-correlation" &&
                (currentUser ? (
                  <ThreatCorrelationView
                    currentUser={currentUser}
                    csrfToken={csrfToken}
                    onNavigateHunting={() => navigate("hunting-room")}
                  />
                ) : (
                  renderProtectedNotice("Threat Correlation Engine")
                ))}
              {route === "ai-assistant" &&
                (currentUser ? (
                  <AiAssistantView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("AI Research Assistant")
                ))}
              {route === "stix-taxii" &&
                (currentUser ? (
                  <StixTaxiiView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("STIX 2.1 & TAXII 2.1 Exchange")
                ))}
              {route === "analytics" &&
                (currentUser ? (
                  <AnalyticsView />
                ) : (
                  renderProtectedNotice("Advanced Analytics")
                ))}
              {route === "notifications" &&
                (currentUser ? (
                  <NotificationsView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("Notification Engine")
                ))}
              {route === "hunting-room" &&
                (currentUser ? (
                  <>
                    <HuntingRoomView currentUser={currentUser} csrfToken={csrfToken} />

                    <HuntingV2Panel csrfToken={csrfToken} />
                  </>
                ) : (
                  renderProtectedNotice("Threat Hunting Room")
                ))}
              {route === "requirements" && (
                <RequirementsView currentUser={currentUser} csrfToken={csrfToken} />
              )}
              {route === "playbooks" && (
                <PlaybooksView currentUser={currentUser} csrfToken={csrfToken} />
              )}
              {route === "assets" && (
                <AssetsView currentUser={currentUser} csrfToken={csrfToken} />
              )}
              {route === "handovers" && (
                <HandoversView currentUser={currentUser} csrfToken={csrfToken} />
              )}

              {route === "detections" &&
                (currentUser ? (
                  <DetectionsView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("Detection Engineering Workbench")
                ))}
              {route === "reports" &&
                (currentUser ? (
                  <ReportsView currentUser={currentUser} csrfToken={csrfToken} />
                ) : (
                  renderProtectedNotice("Report Studio")
                ))}
              {route === "workbench" &&
                (currentUser ? (
                  (() => {
                    const wb = parseWorkbenchSubViewFromHash();
                    return <WorkbenchView initialSubView={wb.subView} reportId={wb.reportId} />;
                  })()
                ) : (
                  renderProtectedNotice("Report Workbench")
                ))}
              {route === "schema" && <SchemaInspectorPanel />}
              {route === "auth" && !currentUser && <div className="auth-hero-stage"><AuthPanel onAuthChange={handleAuthChange} /></div>}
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
                    brandConfig={brandConfig}
                    onBrandConfigChange={setBrandConfig}
                    onPreferencesApplied={handlePreferencesApplied}
                  />
                ) : (
                  renderProtectedNotice("Settings")
                ))}
            </Suspense>
          </main>

          {(route === "dashboard" || route === "about") && <AppFooter />}
        </div>
      </div>

      {currentUser && <FloatingAiDock onNavigate={(r) => navigate(r as RouteId)} />}
    </>
  );
}
