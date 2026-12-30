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
  source: string;
  time: string;
  publishedAt?: string;
  title: string;
  url?: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  scope: "india" | "global";
}

interface DashboardStats {
  registeredSources: number;
  activeSources: number;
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
  registeredSources: 153,
  activeSources: 97,
  ingestedIntel: 706,
  trackedIocs: 0,
  criticalAlerts: 15,
  openHunts: 1,
  reportsPublished: 2,
  activeCorrelations: 0,
};

const FALLBACK_ALERTS: DashboardAlert[] = [
  {
    id: "al-1",
    category: "CERT-In Advisory",
    source: "CERT-In",
    time: "Recent",
    title: "CERT-In High Severity Advisory: SideWinder APT Targeting Indian Defense & Telecom Entities",
    severity: "Critical",
    scope: "india",
  },
  {
    id: "al-2",
    category: "Zero-Day / CVE",
    source: "CISA KEV",
    time: "Recent",
    title: "Active Exploitation Observed Across Enterprise Edge & Linux Infrastructure",
    severity: "Critical",
    scope: "global",
  },
  {
    id: "al-3",
    category: "Vulnerability",
    source: "NIST NVD",
    time: "Recent",
    title: "Multiple High-Severity CVEs Disclosed Requiring Immediate Patch Validation",
    severity: "High",
    scope: "global",
  },
];

function normalizeSeverity(raw?: string | null): "Critical" | "High" | "Medium" | "Low" {
  const v = (raw || "").toLowerCase();
  if (v.includes("crit")) return "Critical";
  if (v.includes("high")) return "High";
  if (v.includes("med")) return "Medium";
  return "Low";
}

function formatShortTime(iso?: string | null): string {
  if (!iso) return "Recent";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "Recent";
  return d.toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function withinWindow(iso: string | undefined, windowKey: TimeWindow): boolean {
  if (!iso) return true;
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return true;
  const now = Date.now();
  // Ignore far-future event dates when checking freshness
  if (ts > now + 86400_000) return false;
  const maxAgeMs =
    windowKey === "24h"
      ? 24 * 3600_000
      : windowKey === "7d"
        ? 7 * 24 * 3600_000
        : 30 * 24 * 3600_000;
  return now - ts <= maxAgeMs;
}

export function DashboardView({ currentUser, onNavigate }: DashboardViewProps) {
  const [timeWindow, setTimeWindow] = useState<TimeWindow>("7d");
  const [geoScope, setGeoScope] = useState<GeoScope>("all");
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [liveAlerts, setLiveAlerts] = useState<DashboardAlert[]>(FALLBACK_ALERTS);
  const [bookmarked, setBookmarked] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string>("Just now");

  const go = (route: string) => {
    if (onNavigate) onNavigate(route);
    else window.location.hash = `#/${route}`;
  };

  const loadDashboardData = useCallback(async () => {
    setRefreshing(true);
    try {
      const [summaryRes, itemsRes] = await Promise.all([
        fetch("/api/v1/dashboard/summary", { credentials: "include" }).catch(() => null),
        fetch("/api/v1/feeds/items?limit=60", { credentials: "include" }).catch(() => null),
      ]);

      if (summaryRes && summaryRes.ok) {
        const data = (await summaryRes.json()) as SummaryApiPayload;
        const k = data?.kpis;
        if (k) {
          setStats((prev) => ({
            registeredSources: typeof k.total_sources === "number" ? k.total_sources : prev.registeredSources,
            activeSources: typeof k.enabled_sources === "number" ? k.enabled_sources : prev.activeSources,
            ingestedIntel: typeof k.total_intel_items === "number" ? k.total_intel_items : prev.ingestedIntel,
            trackedIocs: typeof k.total_iocs === "number" ? k.total_iocs : prev.trackedIocs,
            criticalAlerts:
              typeof k.critical_high_certin_advisories === "number"
                ? k.critical_high_certin_advisories
                : prev.criticalAlerts,
            openHunts: typeof k.open_hunts === "number" ? k.open_hunts : prev.openHunts,
            reportsPublished: typeof k.total_reports === "number" ? k.total_reports : prev.reportsPublished,
            activeCorrelations: typeof k.total_correlations === "number" ? k.total_correlations : prev.activeCorrelations,
          }));
        }
      }

      if (itemsRes && itemsRes.ok) {
        const payload = await itemsRes.json();
        const rawList: Array<Record<string, unknown>> = Array.isArray(payload)
          ? payload
          : Array.isArray(payload?.items)
            ? payload.items
            : [];

        if (rawList.length > 0) {
          const mapped: DashboardAlert[] = rawList.map((item, idx) => {
            const regionStr = String(item.region || item.source_region || "global").toLowerCase();
            const sourceName = String(item.source_name || item.source || "Intel Feed");
            const isIndia =
              regionStr.includes("india") ||
              sourceName.toLowerCase().includes("cert-in") ||
              sourceName.toLowerCase().includes("rbi") ||
              sourceName.toLowerCase().includes("sebi");
            const publishedIso = typeof item.published_at === "string" ? item.published_at : undefined;
            return {
              id: String(item.id || `live-${idx}`),
              category: String(item.category || item.threat_type || "Intelligence").replace(/_/g, " "),
              source: sourceName,
              time: formatShortTime(publishedIso),
              publishedAt: publishedIso,
              title: String(item.title || "Untitled Intelligence Item"),
              url: typeof item.canonical_url === "string" ? item.canonical_url : undefined,
              severity: normalizeSeverity(String(item.severity_hint || item.severity || "low")),
              scope: isIndia ? "india" : "global",
            };
          });
          setLiveAlerts(mapped);
        }
      }
      setLastUpdated(
        new Date().toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })
      );
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboardData();
  }, [loadDashboardData]);

  const scopedAlerts = useMemo(() => {
    const byGeo = geoScope === "all" ? liveAlerts : liveAlerts.filter((a) => a.scope === geoScope);
    const byTime = byGeo.filter((a) => withinWindow(a.publishedAt, timeWindow));
    return byTime.length > 0 ? byTime : byGeo;
  }, [liveAlerts, geoScope, timeWindow]);

  const severityStats = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const item of scopedAlerts) {
      counts[item.severity] += 1;
    }
    const total = Math.max(1, scopedAlerts.length);
    return [
      { label: "Critical", count: counts.Critical, pct: Math.round((counts.Critical / total) * 100), bar: "bg-rose-500", text: "text-rose-400" },
      { label: "High", count: counts.High, pct: Math.round((counts.High / total) * 100), bar: "bg-amber-500", text: "text-amber-400" },
      { label: "Medium", count: counts.Medium, pct: Math.round((counts.Medium / total) * 100), bar: "bg-cyan-500", text: "text-cyan-400" },
      { label: "Low", count: counts.Low, pct: Math.round((counts.Low / total) * 100), bar: "bg-emerald-500", text: "text-emerald-400" },
    ];
  }, [scopedAlerts]);

  const topCategories = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of scopedAlerts) {
      const key = item.category || "General";
      map.set(key, (map.get(key) || 0) + 1);
    }
    const sorted = Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
    const maxVal = Math.max(1, ...sorted.map(([, c]) => c));
    return sorted.map(([name, count]) => ({
      name,
      count,
      pct: Math.round((count / maxVal) * 100),
    }));
  }, [scopedAlerts]);

  const priorityAlerts = useMemo(() => {
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3 };
    return [...scopedAlerts].sort((a, b) => rank[a.severity] - rank[b.severity]).slice(0, 8);
  }, [scopedAlerts]);

  const indiaCount = useMemo(() => liveAlerts.filter((a) => a.scope === "india").length, [liveAlerts]);
  const globalCount = useMemo(() => liveAlerts.filter((a) => a.scope === "global").length, [liveAlerts]);

  return (
    <div
      className="space-y-6 p-6 text-slate-100"
      data-testid="dashboard-view"
      data-analyst={currentUser.email}
    >
      {/* Top Command Header */}
      <div className="flex flex-col gap-4 rounded-2xl border border-slate-800 bg-slate-900/90 p-5 xl:flex-row xl:items-center xl:justify-between">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight text-white">SOC Command Dashboard</h1>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/30">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
              LIVE · {lastUpdated}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Real-time India &amp; Global threat posture, severity analytics, and high-priority triage queue.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Time Window Segmented Controls */}
          <div className="inline-flex rounded-xl border border-slate-700 bg-slate-950 p-1 text-xs">
            {(["24h", "7d", "30d"] as TimeWindow[]).map((w) => (
              <button
                key={w}
                type="button"
                onClick={() => setTimeWindow(w)}
                className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                  timeWindow === w
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                {w.toUpperCase()}
              </button>
            ))}
          </div>

          {/* Region Scope Segmented Controls */}
          <div className="inline-flex rounded-xl border border-slate-700 bg-slate-950 p-1 text-xs">
            {(
              [
                { id: "all", label: "All" },
                { id: "india", label: "India Focus" },
                { id: "global", label: "Global" },
              ] as Array<{ id: GeoScope; label: string }>
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setGeoScope(opt.id)}
                className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                  geoScope === opt.id
                    ? "bg-violet-500 text-white"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void loadDashboardData()}
            disabled={refreshing}
            className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
          >
            {refreshing ? "Refreshing..." : "Refresh Live"}
          </button>
        </div>
      </div>

      {/* Primary KPI Strip (SOC-Focused, Clickable) */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <button
          type="button"
          onClick={() => go("global-feed")}
          className="rounded-2xl border border-cyan-500/30 bg-slate-900/90 p-5 text-left transition hover:border-cyan-400/60"
        >
          <p className="text-xs font-semibold uppercase tracking-wider text-cyan-400">Ingested Intelligence</p>
          <p className="mt-2 text-3xl font-bold text-white">{stats.ingestedIntel}</p>
          <p className="mt-1 text-xs text-slate-400">
            {stats.activeSources} active of {stats.registeredSources} registered sources
          </p>
        </button>

        <button
          type="button"
          onClick={() => go("certin")}
          className="rounded-2xl border border-rose-500/30 bg-slate-900/90 p-5 text-left transition hover:border-rose-400/60"
        >
          <p className="text-xs font-semibold uppercase tracking-wider text-rose-400">Critical / High Alerts</p>
          <p className="mt-2 text-3xl font-bold text-white">
            {severityStats[0].count + severityStats[1].count}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {severityStats[0].count} Critical · {severityStats[1].count} High in current view
          </p>
        </button>

        <button
          type="button"
          onClick={() => go("india-feed")}
          className="rounded-2xl border border-amber-500/30 bg-slate-900/90 p-5 text-left transition hover:border-amber-400/60"
        >
          <p className="text-xs font-semibold uppercase tracking-wider text-amber-400">India vs Global Stream</p>
          <p className="mt-2 text-3xl font-bold text-white">
            {indiaCount} <span className="text-lg font-normal text-slate-500">/</span> {globalCount}
          </p>
          <p className="mt-1 text-xs text-slate-400">India advisories vs international feed items</p>
        </button>

        <button
          type="button"
          onClick={() => go("hunting-room")}
          className="rounded-2xl border border-emerald-500/30 bg-slate-900/90 p-5 text-left transition hover:border-emerald-400/60"
        >
          <p className="text-xs font-semibold uppercase tracking-wider text-emerald-400">Operations &amp; Output</p>
          <p className="mt-2 text-3xl font-bold text-white">
            {stats.openHunts} <span className="text-sm font-normal text-slate-400">Hunts</span> · {stats.reportsPublished}{" "}
            <span className="text-sm font-normal text-slate-400">Reports</span>
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {stats.trackedIocs} Tracked IOCs · {stats.activeCorrelations} Correlations
          </p>
        </button>
      </div>

      {/* Visual SOC Analytics Row (Graphs) */}
      <div className="grid gap-6 xl:grid-cols-2">
        {/* Severity Distribution Graph */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/90 p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Severity Distribution Graph</h2>
              <p className="text-xs text-slate-400">
                Breakdown of {scopedAlerts.length} intelligence items ({geoScope.toUpperCase()} · {timeWindow.toUpperCase()})
              </p>
            </div>
            <button
              type="button"
              onClick={() => go("certin")}
              className="rounded-lg bg-slate-800 px-3 py-1 text-xs font-medium text-cyan-300 hover:bg-slate-700"
            >
              Advisories →
            </button>
          </div>

          <div className="space-y-3.5">
            {severityStats.map((row) => (
              <div key={row.label} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className={`font-semibold ${row.text}`}>{row.label}</span>
                  <span className="text-slate-300">
                    {row.count} ({row.pct}%)
                  </span>
                </div>
                <div className="h-3 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${row.bar}`}
                    style={{ width: `${Math.max(row.pct, row.count > 0 ? 4 : 0)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Category Volume Graph */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/90 p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">Top Threat Categories</h2>
              <p className="text-xs text-slate-400">Live volume by intelligence category</p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => go("india-feed")}
                className="rounded-lg bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-300 hover:bg-amber-500/25"
              >
                India Feed
              </button>
              <button
                type="button"
                onClick={() => go("global-feed")}
                className="rounded-lg bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25"
              >
                Global Feed
              </button>
            </div>
          </div>

          <div className="space-y-3.5">
            {topCategories.length === 0 ? (
              <p className="text-sm text-slate-400">No items in selected scope.</p>
            ) : (
              topCategories.map((cat, idx) => (
                <div key={cat.name} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="capitalize font-medium text-slate-200">{cat.name}</span>
                    <span className="font-semibold text-cyan-300">{cat.count}</span>
                  </div>
                  <div className="h-3 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${
                        idx % 2 === 0 ? "bg-cyan-500" : "bg-violet-500"
                      }`}
                      style={{ width: `${Math.max(cat.pct, 6)}%` }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* High-Priority Live Alerts Table */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/90 p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">High-Priority Intelligence Alerts</h2>
            <p className="text-xs text-slate-400">
              Live prioritized feed items — click Open to inspect or Hunt to pivot into Hunting Room.
            </p>
          </div>
          <button
            type="button"
            onClick={() => go(geoScope === "india" ? "india-feed" : "global-feed")}
            className="rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/25"
          >
            Open Full Feed →
          </button>
        </div>

        <div className="overflow-x-auto rounded-xl border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950 text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Source / Region</th>
                <th className="px-3 py-2.5">Intelligence Title</th>
                <th className="px-3 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {priorityAlerts.map((alert) => (
                <tr key={alert.id} className="bg-slate-900/60 transition hover:bg-slate-800/70">
                  <td className="whitespace-nowrap px-3 py-3 align-top">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-semibold ${
                        alert.severity === "Critical"
                          ? "bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40"
                          : alert.severity === "High"
                            ? "bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40"
                            : alert.severity === "Medium"
                              ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40"
                              : "bg-slate-700 text-slate-300"
                      }`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 align-top">
                    <div className="text-xs font-medium text-slate-200">{alert.source}</div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-400">
                      <span
                        className={`rounded px-1.5 py-0.5 uppercase ${
                          alert.scope === "india"
                            ? "bg-amber-500/15 text-amber-300"
                            : "bg-indigo-500/15 text-indigo-300"
                        }`}
                      >
                        {alert.scope}
                      </span>
                      <span>{alert.time}</span>
                    </div>
                  </td>
                  <td className="px-3 py-3 align-top font-medium text-slate-100">{alert.title}</td>
                  <td className="whitespace-nowrap px-3 py-3 align-top text-right">
                    <div className="inline-flex gap-1.5 text-xs">
                      {alert.url ? (
                        <a
                          href={alert.url}
                          target="_blank"
                          rel="noreferrer"
                          className="rounded-md bg-cyan-500/15 px-2.5 py-1 font-medium text-cyan-300 hover:bg-cyan-500/25"
                        >
                          Open
                        </a>
                      ) : (
                        <button
                          type="button"
                          onClick={() => go("global-feed")}
                          className="rounded-md bg-cyan-500/15 px-2.5 py-1 font-medium text-cyan-300 hover:bg-cyan-500/25"
                        >
                          Open
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setBookmarked((p) => ({ ...p, [alert.id]: !p[alert.id] }))}
                        className={`rounded-md px-2.5 py-1 font-medium ${
                          bookmarked[alert.id]
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                        }`}
                      >
                        {bookmarked[alert.id] ? "Saved" : "Save"}
                      </button>
                      <button
                        type="button"
                        onClick={() => go("hunting-room")}
                        className="rounded-md bg-violet-500/15 px-2.5 py-1 font-medium text-violet-300 hover:bg-violet-500/25"
                      >
                        Hunt
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
