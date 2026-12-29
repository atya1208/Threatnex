import { useCallback, useEffect, useMemo, useState } from "react";
import type { AuthUser } from "../auth/types";

type TimeWindow = "24h" | "7d" | "30d";
type GeoScope = "all" | "india" | "global";

export interface DashboardViewProps {
  currentUser: AuthUser;
  onNavigate?: (route: string) => void;
}

interface DashboardAlert {
  id: string;
  category: string;
  time: string;
  title: string;
  severity: "Critical" | "High" | "Medium";
  scope: "india" | "global";
}

interface DashboardStats {
  registeredSources: number;
  activeSources: number;
  keyGatedSources: number;
  ingestedIntel: number;
  trackedIocs: number;
  criticalAlerts: number;
  openHunts: number;
  reportsPublished: number;
  activeCorrelations: number;
}

interface SummaryApiPayload {
  kpis?: {
    total_sources?: number;
    enabled_sources?: number;
    total_intel_items?: number;
    total_iocs?: number;
    high_critical_iocs?: number;
    critical_high_certin_advisories?: number;
    open_tasks?: number;
    total_correlations?: number;
    total_reports?: number;
    open_hunts?: number;
  };
}

const DEFAULT_STATS: DashboardStats = {
  registeredSources: 92,
  activeSources: 88,
  keyGatedSources: 4,
  ingestedIntel: 158,
  trackedIocs: 5,
  criticalAlerts: 4,
  openHunts: 3,
  reportsPublished: 2,
  activeCorrelations: 7,
};

const DEFAULT_ALERTS: DashboardAlert[] = [
  {
    id: "al-1",
    category: "Zero-Day / CVE",
    time: "28 Dec, 08:15 IST",
    title:
      "CERT-In High Severity Advisory: SideWinder APT Targeting Indian Defense & Telecom Entities",
    severity: "Critical",
    scope: "india",
  },
  {
    id: "al-2",
    category: "Breach / Attack",
    time: "28 Dec, 08:53 IST",
    title:
      "Japan's My Number Portal Breach May Expose 300,000 People's Data and Bank Accounts",
    severity: "Critical",
    scope: "global",
  },
  {
    id: "al-3",
    category: "Zero-Day / CVE",
    time: "28 Dec, 08:41 IST",
    title:
      "Google Uncovers Year-Old Anacron Backdoor Affecting Debian, Ubuntu & Kali Linux",
    severity: "High",
    scope: "global",
  },
  {
    id: "al-4",
    category: "Breach / Attack",
    time: "27 Dec, 22:15 IST",
    title:
      "KFC Japan Data Breach Exposes Stolen Customer Details and Prepaid Card PINs",
    severity: "High",
    scope: "global",
  },
];

const TELEMETRY_ITEMS = [
  {
    scope: "india" as const,
    text: "New Delhi / India — SideWinder-related spearphishing & ClickOnce activity",
  },
  {
    scope: "global" as const,
    text: "Frankfurt / EU Relay — suspicious staging relay infrastructure",
  },
  {
    scope: "global" as const,
    text: "Tokyo / Breach — exposed citizen & financial data reporting",
  },
];

const ANALYST_QUEUE = [
  "3 alerts pending triage",
  "2 indicators awaiting enrichment",
  "1 hunt requires evidence review",
  "1 report draft pending analyst input",
];

const CORRELATIONS = [
  "New IOC linked to known malware delivery chain",
  "Campaign overlap identified across regional phishing reports",
  "Shared infrastructure cluster observed across multiple alerts",
  "Confidence update applied to related threat entity set",
];

const HUNT_ACTIVITY = [
  "Regional phishing review — Active",
  "Updated 2h ago",
  "1 evidence item pending review",
];

const MODULES = [
  { label: "Feed Engine & Global Feed", route: "feeds" },
  { label: "Live IP & IOC Enrichment", route: "enrichment" },
  { label: "STIX 2.1 / TAXII Exchange", route: "stix-taxii" },
  { label: "Threat Hunting Room", route: "hunting-room" },
  { label: "Report Studio & Analytics", route: "reports" },
];

const ARCHITECTURE = [
  "77 PostgreSQL Tables",
  "74 FORCE Row-Level Security (RLS)",
  "AES-256-GCM Encrypted Vault",
  "Offline-First PWA (Service Worker v2)",
  "FastAPI + React + TypeScript",
];

export function DashboardView({ currentUser, onNavigate }: DashboardViewProps) {
  const [timeWindow, setTimeWindow] = useState<TimeWindow>("24h");
  const [geoScope, setGeoScope] = useState<GeoScope>("all");
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [bookmarked, setBookmarked] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);

  const loadLiveStats = useCallback(async () => {
    setRefreshing(true);
    try {
      const res = await fetch("/api/v1/dashboard/summary", {
        credentials: "include",
      });
      if (!res.ok) return;
      const data = (await res.json()) as SummaryApiPayload;
      const k = data?.kpis;
      if (!k) return;

      setStats((prev) => {
        const totalSources =
          typeof k.total_sources === "number" && k.total_sources > 0
            ? k.total_sources
            : prev.registeredSources;
        const activeSources =
          typeof k.enabled_sources === "number" && k.enabled_sources > 0
            ? k.enabled_sources
            : Math.max(0, totalSources - prev.keyGatedSources);
        const keyGatedSources = Math.max(0, totalSources - activeSources);

        return {
          registeredSources: totalSources,
          activeSources,
          keyGatedSources,
          ingestedIntel:
            typeof k.total_intel_items === "number" && k.total_intel_items > 0
              ? k.total_intel_items
              : prev.ingestedIntel,
          trackedIocs:
            typeof k.total_iocs === "number" ? k.total_iocs : prev.trackedIocs,
          criticalAlerts:
            typeof k.critical_high_certin_advisories === "number"
              ? k.critical_high_certin_advisories
              : typeof k.high_critical_iocs === "number"
                ? k.high_critical_iocs
                : prev.criticalAlerts,
          openHunts:
            typeof k.open_hunts === "number"
              ? k.open_hunts
              : typeof k.open_tasks === "number"
                ? k.open_tasks
                : prev.openHunts,
          reportsPublished:
            typeof k.total_reports === "number"
              ? k.total_reports
              : prev.reportsPublished,
          activeCorrelations:
            typeof k.total_correlations === "number"
              ? k.total_correlations
              : prev.activeCorrelations,
        };
      });
    } catch {
      // Retain defaults when offline or unauthenticated in tests
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadLiveStats();
  }, [loadLiveStats, timeWindow]);

  const filteredAlerts = useMemo(
    () =>
      geoScope === "all"
        ? DEFAULT_ALERTS
        : DEFAULT_ALERTS.filter((a) => a.scope === geoScope),
    [geoScope]
  );

  const filteredTelemetry = useMemo(
    () =>
      geoScope === "all"
        ? TELEMETRY_ITEMS
        : TELEMETRY_ITEMS.filter((t) => t.scope === geoScope),
    [geoScope]
  );

  const cycleTimeWindow = () =>
    setTimeWindow((prev) => (prev === "24h" ? "7d" : prev === "7d" ? "30d" : "24h"));

  const cycleGeoScope = () =>
    setGeoScope((prev) => (prev === "all" ? "india" : prev === "india" ? "global" : "all"));

  const scopeLabel =
    geoScope === "all" ? "India + Global" : geoScope === "india" ? "India Focus" : "Global Only";

  const go = (route: string) => {
    if (onNavigate) {
      onNavigate(route);
    } else {
      window.location.hash = `#/${route}`;
    }
  };

  const topKpis = [
    {
      title: "Registered Sources",
      value: String(stats.registeredSources),
      subtext: `${stats.activeSources} active · ${stats.keyGatedSources} key-gated`,
    },
    {
      title: "Ingested Intelligence",
      value: String(stats.ingestedIntel),
      subtext: "Color-coded and triaged",
    },
    {
      title: "Tracked IOCs",
      value: String(stats.trackedIocs),
      subtext: "IP, Domain, SHA-256, CVE",
    },
    {
      title: "Critical Alerts",
      value: String(stats.criticalAlerts),
      subtext: "Require immediate review",
    },
  ];

  const secondaryKpis = [
    {
      title: "Open Hunts",
      value: String(stats.openHunts),
      subtext: "1 updated in the last 24h",
    },
    {
      title: "Reports Published",
      value: String(stats.reportsPublished),
      subtext: "Current reporting cycle",
    },
    {
      title: "Active Correlations",
      value: String(stats.activeCorrelations),
      subtext: "Newly linked entities",
    },
    {
      title: "Security Posture",
      value: "74 RLS policies",
      subtext: "77 tables · AES-256-GCM",
    },
  ];

  return (
    <div
      className="space-y-6 p-6 text-slate-900 dark:text-slate-100"
      data-testid="dashboard-view"
      data-analyst={currentUser.email}
    >
      {/* Header */}
      <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
          <p className="mt-1 max-w-3xl text-sm text-slate-600 dark:text-slate-400">
            Operational view of current intelligence, alert priorities, analyst actions, and platform status.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={cycleTimeWindow}
            className="rounded-xl border border-slate-300 bg-white px-4 py-2 text-sm text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Last {timeWindow}
          </button>
          <button
            type="button"
            onClick={cycleGeoScope}
            className="rounded-xl border border-slate-300 bg-white px-4 py-2 text-sm text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            {scopeLabel}
          </button>
          <button
            type="button"
            onClick={() => void loadLiveStats()}
            disabled={refreshing}
            className="rounded-xl bg-cyan-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
          >
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* KPI Row 1 */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {topKpis.map((item) => (
          <section
            key={item.title}
            className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
          >
            <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">
              {item.title}
            </p>
            <p className="mt-3 text-2xl font-semibold">{item.value}</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{item.subtext}</p>
          </section>
        ))}
      </div>

      {/* KPI Row 2 */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {secondaryKpis.map((item) => (
          <section
            key={item.title}
            className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
          >
            <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">
              {item.title}
            </p>
            <p className="mt-3 text-2xl font-semibold">{item.value}</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{item.subtext}</p>
          </section>
        ))}
      </div>

      {/* Telemetry + Alerts */}
      <div className="grid gap-6 xl:grid-cols-[1fr_1.2fr]">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="mb-4">
            <h2 className="text-lg font-semibold">India &amp; Global Threat Telemetry</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Live operational view of priority regional and international intelligence activity.
            </p>
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">Live Telemetry</p>
            <div className="mt-4 space-y-3">
              {filteredTelemetry.map((item) => (
                <div
                  key={item.text}
                  className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/40"
                >
                  <p className="text-sm text-slate-800 dark:text-slate-200">{item.text}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold">High-Priority Intelligence Alerts</h2>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                Recent alerts requiring analyst review, validation, or escalation.
              </p>
            </div>
            <button
              type="button"
              onClick={() => go("feeds")}
              className="text-sm font-medium text-cyan-600 hover:text-cyan-500 dark:text-cyan-400 dark:hover:text-cyan-300"
            >
              View All →
            </button>
          </div>

          <div className="space-y-3">
            {filteredAlerts.map((alert) => (
              <div
                key={alert.id}
                className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="rounded-full bg-slate-200 px-2.5 py-1 text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                    {alert.category}
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-1 ${
                      alert.severity === "Critical"
                        ? "bg-rose-500/15 text-rose-600 dark:text-rose-300"
                        : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                    }`}
                  >
                    {alert.severity}
                  </span>
                  <span className="text-slate-500">{alert.time}</span>
                </div>

                <p className="mt-3 text-sm font-medium leading-6 text-slate-900 dark:text-slate-100">
                  {alert.title}
                </p>

                <div className="mt-3 flex flex-wrap gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => go("feeds")}
                    className="text-cyan-600 hover:text-cyan-500 dark:text-cyan-400 dark:hover:text-cyan-300"
                  >
                    Open
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setBookmarked((prev) => ({ ...prev, [alert.id]: !prev[alert.id] }))
                    }
                    className="text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    {bookmarked[alert.id] ? "Bookmarked" : "Bookmark"}
                  </button>
                  <button
                    type="button"
                    onClick={() => go("hunting-room")}
                    className="text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    Promote to Hunt
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Analyst workflow row */}
      <div className="grid gap-6 xl:grid-cols-3">
        {[
          {
            title: "Analyst Action Queue",
            subtitle: "Operational tasks and intelligence items requiring review or follow-up.",
            items: ANALYST_QUEUE,
          },
          {
            title: "Recent Correlations",
            subtitle:
              "Newly identified links across indicators, malware, campaigns, and related reporting.",
            items: CORRELATIONS,
          },
          {
            title: "Hunt Activity",
            subtitle: "Current threat hunting activity and evidence review status.",
            items: HUNT_ACTIVITY,
          },
        ].map((panel) => (
          <section
            key={panel.title}
            className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
          >
            <h2 className="text-lg font-semibold">{panel.title}</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{panel.subtitle}</p>
            <div className="mt-4 space-y-3">
              {panel.items.map((item) => (
                <div
                  key={item}
                  className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <p className="text-sm text-slate-800 dark:text-slate-200">{item}</p>
                </div>
              ))}
            </div>
          </section>
        ))}
      </div>

      {/* Platform / info row */}
      <div className="grid gap-6 xl:grid-cols-3">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Platform Modules</h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Core analyst workflows available in THREATNEX.
          </p>
          <div className="mt-4 space-y-2">
            {MODULES.map((mod) => (
              <button
                key={mod.label}
                type="button"
                onClick={() => go(mod.route)}
                className="block w-full rounded-lg border border-slate-200 bg-slate-50 p-3 text-left text-sm text-slate-800 hover:border-cyan-500/50 dark:border-slate-800 dark:bg-slate-950/50 dark:text-slate-200"
              >
                {mod.label}
              </button>
            ))}
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Architecture &amp; Security</h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Deployment and protection characteristics of the current platform environment.
          </p>
          <div className="mt-4 space-y-2">
            {ARCHITECTURE.map((item) => (
              <div
                key={item}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/50"
              >
                <p className="text-sm text-slate-800 dark:text-slate-200">{item}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">About THREATNEX</h2>
          <p className="mt-4 text-sm leading-6 text-slate-700 dark:text-slate-300">
            THREATNEX is an offline-capable cyber threat intelligence workbench built for analysts
            to collect, enrich, hunt, assess, and report without unnecessary external data exposure.
          </p>
        </section>
      </div>

      {/* Footer info row */}
      <div className="grid gap-6 xl:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Version &amp; Deployment</h2>
          <div className="mt-4 space-y-2 text-sm text-slate-700 dark:text-slate-300">
            <p>Version v2.0.1</p>
            <p>Production Ready</p>
            <p>Single-command deploy: run_threatnex.py</p>
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Platform Owner / Contact</h2>
          <div className="mt-4 space-y-2 text-sm text-slate-700 dark:text-slate-300">
            <p>Atyanand Singh</p>
            <p>Threat Intelligence Analyst</p>
            <p>New Delhi, India</p>
          </div>
        </section>
      </div>
    </div>
  );
}

export default DashboardView;
