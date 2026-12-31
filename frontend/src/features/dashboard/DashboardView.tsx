import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AuthUser } from "../auth/types";

type GeoScope = "all" | "india" | "global";
type SeverityFilter = "All" | "Critical" | "High" | "Medium" | "Low";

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
  registeredSources: 0,
  activeSources: 0,
  ingestedIntel: 0,
  trackedIocs: 0,
  criticalAlerts: 0,
  openHunts: 0,
  reportsPublished: 0,
  activeCorrelations: 0,
};

function inferSeverity(raw: string | null | undefined, title: string): "Critical" | "High" | "Medium" | "Low" {
  const v = (raw || "").toLowerCase();
  if (v.includes("crit")) return "Critical";
  if (v.includes("high")) return "High";
  if (v.includes("med")) return "Medium";
  if (v.includes("low")) return "Low";

  const t = title.toLowerCase();
  if (/(zero-day|0-day|rce|remote code execution|critical|actively exploited|ransomware|sidewinder|backdoor|kev)/.test(t)) {
    return "Critical";
  }
  if (/(high|cve-202|vulnerability|exploit|breach|malware|phishing|botnet|trojan|c2|ciad|civn)/.test(t)) {
    return "High";
  }
  if (/(medium|advisory|patch|update|security bulletin|flaw|bypass)/.test(t)) {
    return "Medium";
  }
  return "Low";
}

function inferCategory(raw: string | null | undefined, title: string): string {
  const v = (raw || "").trim().toLowerCase();
  if (v && v !== "general" && v !== "intelligence" && v !== "unknown") {
    return v.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }
  const t = title.toLowerCase();
  if (/(cert-in|ciad|civn|advisory|bulletin|rbi|sebi|nciipc)/.test(t)) return "Advisories";
  if (/(cve-|zero-day|0-day|vulnerability|patch|rce|flaw)/.test(t)) return "Vulnerabilities";
  if (/(ransomware|breach|leak|extortion|hack|data exposed)/.test(t)) return "Breach & Ransomware";
  if (/(malware|trojan|backdoor|botnet|c2|stealer|phishing|apt|sidewinder)/.test(t)) return "Malware & APT";
  if (/(news|report|update|campaign|brief|disruption)/.test(t)) return "News";
  return "Threat Research";
}

function inferScope(regionRaw: string, sourceName: string, title: string): "india" | "global" {
  const combined = `${regionRaw} ${sourceName} ${title}`.toLowerCase();
  if (/(india|cert-in|ciad-|civn-|nciipc|rbi|sebi|meity|npci|sidewinder|bharat)/.test(combined)) {
    return "india";
  }
  return "global";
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

function matchesDateFilter(iso: string | undefined, selectedDate: string): boolean {
  if (!selectedDate || !iso) return true;
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return true;
  const start = new Date(`${selectedDate}T00:00:00`).getTime();
  const end = start + 86_400_000;
  return ts >= start && ts <= end;
}

function heatTileStyle(pct: number, count: number): { bg: string; border: string; text: string } {
  if (count === 0) {
    return {
      bg: "rgba(30, 41, 59, 0.45)",
      border: "rgba(71, 85, 105, 0.35)",
      text: "#94a3b8",
    };
  }
  if (pct >= 50) {
    return {
      bg: "rgba(14, 116, 144, 0.42)",
      border: "rgba(34, 211, 238, 0.45)",
      text: "#e0f2fe",
    };
  }
  if (pct >= 20) {
    return {
      bg: "rgba(180, 83, 9, 0.32)",
      border: "rgba(251, 191, 36, 0.40)",
      text: "#fef3c7",
    };
  }
  return {
    bg: "rgba(15, 118, 110, 0.32)",
    border: "rgba(45, 212, 191, 0.38)",
    text: "#ccfbf1",
  };
}

export function DashboardView({ currentUser, onNavigate }: DashboardViewProps) {
  const [selectedDate, setSelectedDate] = useState<string>("");
  const [geoScope, setGeoScope] = useState<GeoScope>("all");
  const [feedsMenuOpen, setFeedsMenuOpen] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("All");
  const [sevMenuOpen, setSevMenuOpen] = useState(false);
  const [hoveredSev, setHoveredSev] = useState<{ label: string; count: number; pct: number } | null>(null);
  const [hoveredDay, setHoveredDay] = useState<{ label: string; count: number } | null>(null);
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [liveAlerts, setLiveAlerts] = useState<DashboardAlert[]>([]);
  const [bookmarked, setBookmarked] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string>("--:--");

  const dateInputRef = useRef<HTMLInputElement | null>(null);
  const feedsMenuRef = useRef<HTMLDivElement | null>(null);
  const sevMenuRef = useRef<HTMLDivElement | null>(null);

  const go = (route: string) => {
    if (onNavigate) onNavigate(route);
    else window.location.hash = `#/${route}`;
  };

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (feedsMenuRef.current && !feedsMenuRef.current.contains(e.target as Node)) {
        setFeedsMenuOpen(false);
      }
      if (sevMenuRef.current && !sevMenuRef.current.contains(e.target as Node)) {
        setSevMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const loadDashboardData = useCallback(async () => {
    setRefreshing(true);
    try {
      const [summaryRes, globalItemsRes, fallbackItemsRes] = await Promise.all([
        fetch("/api/v1/dashboard/summary", { credentials: "include" }).catch(() => null),
        fetch("/api/v1/global-feed/items?limit=150", { credentials: "include" }).catch(() => null),
        fetch("/api/v1/feeds/items?limit=150", { credentials: "include" }).catch(() => null),
      ]);

      if (summaryRes && summaryRes.ok) {
        const data = (await summaryRes.json()) as SummaryApiPayload;
        const k = data?.kpis;
        if (k) {
          setStats({
            registeredSources: typeof k.total_sources === "number" ? k.total_sources : 0,
            activeSources: typeof k.enabled_sources === "number" ? k.enabled_sources : 0,
            ingestedIntel: typeof k.total_intel_items === "number" ? k.total_intel_items : 0,
            trackedIocs: typeof k.total_iocs === "number" ? k.total_iocs : 0,
            criticalAlerts:
              typeof k.critical_high_certin_advisories === "number" ? k.critical_high_certin_advisories : 0,
            openHunts: typeof k.open_hunts === "number" ? k.open_hunts : 0,
            reportsPublished: typeof k.total_reports === "number" ? k.total_reports : 0,
            activeCorrelations: typeof k.total_correlations === "number" ? k.total_correlations : 0,
          });
        }
      }

      const itemsRes = globalItemsRes && globalItemsRes.ok ? globalItemsRes : fallbackItemsRes;
      if (itemsRes && itemsRes.ok) {
        const payload = await itemsRes.json();
        const rawList: Array<Record<string, unknown>> = Array.isArray(payload)
          ? payload
          : Array.isArray(payload?.items)
            ? payload.items
            : [];

        const mapped: DashboardAlert[] = rawList.map((item, idx) => {
          const title = String(item.title || "Untitled Intelligence Item");
          const sourceName = String(
            item.source_name || item.source || (title.includes("CERT-In") ? "CERT-In" : "Intel Feed")
          );
          const regionStr = String(item.region || item.source_region || "");
          const publishedIso =
            typeof item.published_at === "string"
              ? item.published_at
              : typeof item.collected_at === "string"
                ? item.collected_at
                : undefined;

          return {
            id: String(item.id || `live-${idx}`),
            category: inferCategory(String(item.category || item.threat_type || ""), title),
            source: sourceName,
            time: formatShortTime(publishedIso),
            publishedAt: publishedIso,
            title,
            url:
              typeof item.canonical_url === "string"
                ? item.canonical_url
                : typeof item.url === "string"
                  ? item.url
                  : undefined,
            severity: inferSeverity(String(item.severity_hint || item.severity || ""), title),
            scope: inferScope(regionStr, sourceName, title),
          };
        });
        setLiveAlerts(mapped);
      }

      setLastUpdated(
        new Date().toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hour12: false })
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
    if (!selectedDate) return byGeo;
    return byGeo.filter((a) => matchesDateFilter(a.publishedAt, selectedDate));
  }, [liveAlerts, geoScope, selectedDate]);

  const severityData = useMemo(() => {
    const c = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const item of scopedAlerts) c[item.severity] += 1;
    const total = Math.max(1, scopedAlerts.length);
    return [
      { label: "Critical" as const, count: c.Critical, pct: Math.round((c.Critical / total) * 100), color: "#e11d48", badge: "text-rose-300" },
      { label: "High" as const, count: c.High, pct: Math.round((c.High / total) * 100), color: "#d97706", badge: "text-amber-300" },
      { label: "Medium" as const, count: c.Medium, pct: Math.round((c.Medium / total) * 100), color: "#0284c7", badge: "text-sky-300" },
      { label: "Low" as const, count: c.Low, pct: Math.round((c.Low / total) * 100), color: "#0d9488", badge: "text-teal-300" },
    ];
  }, [scopedAlerts]);

  const topCategories = useMemo(() => {
    const seedCategories = ["Advisories", "Vulnerabilities", "Breach & Ransomware", "Malware & APT", "News", "Threat Research"];
    const map = new Map<string, number>();
    for (const k of seedCategories) map.set(k, 0);
    for (const item of scopedAlerts) {
      map.set(item.category, (map.get(item.category) || 0) + 1);
    }
    const total = Math.max(1, scopedAlerts.length);
    return Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => {
        const pct = Math.round((count / total) * 100);
        return { name, count, pct, style: heatTileStyle(pct, count) };
      });
  }, [scopedAlerts]);

  // Daily Activity Trend (Area + Line Chart) from real timestamps
  const dailyTrend = useMemo(() => {
    const counts = new Map<string, number>();
    const now = Date.now();
    for (const item of scopedAlerts) {
      if (!item.publishedAt) continue;
      const d = new Date(item.publishedAt);
      if (Number.isNaN(d.getTime()) || d.getTime() > now + 86_400_000) continue;
      const key = d.toISOString().slice(0, 10);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    const sorted = Array.from(counts.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .slice(-10);
    const maxVal = Math.max(1, ...sorted.map(([, v]) => v));
    return sorted.map(([iso, count]) => ({
      iso,
      label: iso.slice(5),
      count,
      norm: count / maxVal,
    }));
  }, [scopedAlerts]);

  // Top Sources Bar Chart
  const topSources = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of scopedAlerts) {
      map.set(item.source, (map.get(item.source) || 0) + 1);
    }
    const sorted = Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
    const maxVal = Math.max(1, ...sorted.map(([, v]) => v));
    return sorted.map(([name, count]) => ({
      name,
      count,
      pct: Math.round((count / maxVal) * 100),
    }));
  }, [scopedAlerts]);

  const priorityAlerts = useMemo(() => {
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3 };
    const filtered =
      severityFilter === "All" ? scopedAlerts : scopedAlerts.filter((a) => a.severity === severityFilter);
    return [...filtered].sort((a, b) => rank[a.severity] - rank[b.severity]).slice(0, 10);
  }, [scopedAlerts, severityFilter]);

  const indiaCount = useMemo(() => liveAlerts.filter((a) => a.scope === "india").length, [liveAlerts]);
  const globalCount = useMemo(() => liveAlerts.filter((a) => a.scope === "global").length, [liveAlerts]);

  const donutSegments = useMemo(() => {
    const total = Math.max(1, scopedAlerts.length);
    const radius = 52;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    return severityData.map((s) => {
      const length = (s.count / total) * circumference;
      const seg = { ...s, dashArray: `${length} ${circumference - length}`, dashOffset: -offset };
      offset += length;
      return seg;
    });
  }, [severityData, scopedAlerts.length]);

  const trendGeometry = useMemo(() => {
    if (dailyTrend.length === 0) return { line: "", area: "", points: [] as Array<{ x: number; y: number; label: string; count: number }> };
    const w = 320;
    const h = 96;
    const padX = 14;
    const padY = 12;
    const innerW = w - padX * 2;
    const innerH = h - padY * 2;
    const step = dailyTrend.length > 1 ? innerW / (dailyTrend.length - 1) : 0;

    const points = dailyTrend.map((d, i) => ({
      x: dailyTrend.length === 1 ? w / 2 : padX + i * step,
      y: padY + innerH - d.norm * innerH,
      label: d.label,
      count: d.count,
    }));

    const line = points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    const first = points[0];
    const last = points[points.length - 1];
    const area = `${line} L${last.x.toFixed(1)},${(h - padY).toFixed(1)} L${first.x.toFixed(1)},${(h - padY).toFixed(1)} Z`;
    return { line, area, points };
  }, [dailyTrend]);

  const openCalendar = () => {
    const el = dateInputRef.current as (HTMLInputElement & { showPicker?: () => void }) | null;
    if (!el) return;
    el.focus();
    if (typeof el.showPicker === "function") {
      try {
        el.showPicker();
      } catch {
        // Native fallback
      }
    }
  };

  const feedsLabel =
    geoScope === "india" ? "Feeds · India Focus" : geoScope === "global" ? "Feeds · Global Focus" : "Feeds · All";

  return (
    <div
      className="space-y-4 p-4 text-slate-100"
      data-testid="dashboard-view"
      data-analyst={currentUser.email}
    >
      {/* Header & Controls */}
      <div className="relative z-30 flex flex-col gap-2.5 rounded-xl border border-slate-800 bg-slate-900 px-4 py-2.5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-base font-bold tracking-tight text-white">Threat Intelligence Overview</h1>
            <span className="inline-flex items-center gap-1 rounded-full bg-teal-500/15 px-2 py-0.5 text-[10px] font-semibold text-teal-300 ring-1 ring-teal-500/30">
              <span className="h-1.5 w-1.5 rounded-full bg-teal-400" />
              SYNCED {lastUpdated}
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Operational CTI command center — monitor posture, trends, advisories, and jump into workflows.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative inline-flex items-center gap-1.5">
            <button
              type="button"
              onClick={openCalendar}
              title="Click to select date"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:border-sky-400/70"
            >
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="h-5 w-5 text-sky-400"
              >
                <rect x="3" y="4" width="18" height="18" rx="2" />
                <line x1="16" y1="2" x2="16" y2="6" />
                <line x1="8" y1="2" x2="8" y2="6" />
                <line x1="3" y1="10" x2="21" y2="10" />
              </svg>
              <span>{selectedDate || "Calendar"}</span>
            </button>
            <input
              ref={dateInputRef}
              type="date"
              value={selectedDate}
              onChange={(e) => setSelectedDate(e.target.value)}
              aria-label="Filter by date"
              className="sr-only"
            />
            {selectedDate && (
              <button
                type="button"
                onClick={() => setSelectedDate("")}
                className="rounded-md bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-300 hover:bg-slate-700"
              >
                Clear
              </button>
            )}
          </div>

          <div ref={feedsMenuRef} className="relative">
            <button
              type="button"
              onClick={() => setFeedsMenuOpen((o) => !o)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 transition hover:border-sky-400/60"
            >
              <span>{feedsLabel}</span>
              <span className="text-[10px]">▾</span>
            </button>
            {feedsMenuOpen && (
              <div className="absolute right-0 z-50 mt-1.5 w-48 rounded-lg border border-slate-700 bg-slate-950 p-1 shadow-2xl">
                {(
                  [
                    { id: "all", label: "All Feeds", desc: "India + Global" },
                    { id: "india", label: "India Focus", desc: "CERT-In & regional" },
                    { id: "global", label: "Global Focus", desc: "International CTI" },
                  ] as Array<{ id: GeoScope; label: string; desc: string }>
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setGeoScope(opt.id);
                      setFeedsMenuOpen(false);
                    }}
                    className={`flex w-full flex-col rounded-md px-2.5 py-1.5 text-left transition ${
                      geoScope === opt.id ? "bg-sky-600 text-white" : "text-slate-200 hover:bg-slate-800"
                    }`}
                  >
                    <span className="text-xs font-semibold">{opt.label}</span>
                    <span className="text-[10px] opacity-75">{opt.desc}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => void loadDashboardData()}
            disabled={refreshing}
            className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-sky-400 disabled:opacity-60"
          >
            {refreshing ? "Syncing..." : "Refresh Live"}
          </button>
        </div>
      </div>

      {/* Top Area: Compact KPI Strip */}
      <div className="relative z-10 grid gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <button
          type="button"
          onClick={() => go("global-feed")}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-left transition hover:border-sky-500/50"
        >
          <p className="text-[10px] font-semibold uppercase tracking-wider text-sky-400">Ingested Intelligence</p>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold text-white">{stats.ingestedIntel}</span>
            <span className="text-xs font-semibold text-slate-300">
              {stats.activeSources} active / {stats.registeredSources}
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => go("certin")}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-left transition hover:border-rose-500/50"
        >
          <p className="text-[10px] font-semibold uppercase tracking-wider text-rose-300">Critical &amp; High Alerts</p>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold text-white">{severityData[0].count + severityData[1].count}</span>
            <span className="text-xs font-medium text-rose-200/80">
              {severityData[0].count}C · {severityData[1].count}H
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => go("india-feed")}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-left transition hover:border-amber-500/50"
        >
          <p className="text-[10px] font-semibold uppercase tracking-wider text-amber-300">India vs Global Stream</p>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold text-white">
              {indiaCount} <span className="text-xs font-normal text-slate-500">/</span> {globalCount}
            </span>
            <span className="text-xs font-medium text-amber-200/80">IN / GL</span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => go("hunting-room")}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-left transition hover:border-teal-500/50"
        >
          <p className="text-[10px] font-semibold uppercase tracking-wider text-teal-300">Operations &amp; Output</p>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold text-white">
              {stats.openHunts} <span className="text-xs font-normal text-slate-400">Hunts</span> · {stats.reportsPublished}{" "}
              <span className="text-xs font-normal text-slate-400">Reports</span>
            </span>
            <span className="text-xs font-medium text-slate-300">{stats.trackedIocs} IOCs</span>
          </div>
        </button>
      </div>

      {/* Middle Area Row 1: Activity Trend (Area/Line) + Top Sources (Bar Chart) */}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <div className="mb-2 flex items-center justify-between">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Ingestion Activity Trend</h2>
              <p className="text-[11px] text-slate-400">
                {hoveredDay
                  ? `${hoveredDay.label}: ${hoveredDay.count} items ingested`
                  : "Daily intelligence volume across active feeds"}
              </p>
            </div>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-300">
              {dailyTrend.length} active days
            </span>
          </div>

          {dailyTrend.length === 0 ? (
            <div className="flex h-28 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-400">
              No timestamped trend data available for the current filter.
            </div>
          ) : (
            <div className="w-full">
              <svg viewBox="0 0 320 96" className="h-28 w-full overflow-visible">
                <defs>
                  <linearGradient id="tnxTrendFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#0ea5e9" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="#0ea5e9" stopOpacity="0.02" />
                  </linearGradient>
                </defs>
                <path d={trendGeometry.area} fill="url(#tnxTrendFill)" />
                <path d={trendGeometry.line} fill="none" stroke="#38bdf8" strokeWidth="2.2" strokeLinejoin="round" />
                {trendGeometry.points.map((pt) => (
                  <g key={pt.label}>
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r="3.5"
                      fill="#0f172a"
                      stroke="#38bdf8"
                      strokeWidth="2"
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredDay({ label: pt.label, count: pt.count })}
                      onMouseLeave={() => setHoveredDay(null)}
                    />
                  </g>
                ))}
              </svg>
              <div className="mt-1 flex justify-between px-2 text-[10px] text-slate-400">
                <span>{dailyTrend[0]?.label}</span>
                <span>{dailyTrend[Math.floor(dailyTrend.length / 2)]?.label}</span>
                <span>{dailyTrend[dailyTrend.length - 1]?.label}</span>
              </div>
            </div>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Top Intelligence Sources</h2>
              <p className="text-[11px] text-slate-400">Volume by source in current scope</p>
            </div>
            <button
              type="button"
              onClick={() => go("sources")}
              className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[10px] font-medium text-sky-300 hover:bg-slate-700"
            >
              Manage Sources →
            </button>
          </div>

          {topSources.length === 0 ? (
            <div className="flex h-28 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-400">
              No source volume data matched current filters.
            </div>
          ) : (
            <div className="space-y-2">
              {topSources.map((src) => (
                <div key={src.name} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="truncate font-medium text-slate-200">{src.name}</span>
                    <span className="font-semibold text-slate-300">{src.count}</span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-sky-500/80 transition-all duration-300"
                      style={{ width: `${Math.max(src.pct, 6)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Middle Area Row 2: Severity Donut + Category Heat-Map */}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Severity Distribution</h2>
              <p className="text-[11px] text-slate-400">
                Hover ring or tiles for exact counts ({geoScope.toUpperCase()}
                {selectedDate ? ` · ${selectedDate}` : ""})
              </p>
            </div>
            <button
              type="button"
              onClick={() => go("certin")}
              className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:bg-slate-700"
            >
              Advisories →
            </button>
          </div>

          <div className="flex flex-col items-center gap-4 sm:flex-row">
            <div className="relative h-32 w-32 shrink-0">
              <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
                <circle cx="70" cy="70" r="52" fill="none" stroke="#1e293b" strokeWidth="15" />
                {donutSegments.map(
                  (seg) =>
                    seg.count > 0 && (
                      <circle
                        key={seg.label}
                        cx="70"
                        cy="70"
                        r="52"
                        fill="none"
                        stroke={seg.color}
                        strokeWidth="15"
                        strokeDasharray={seg.dashArray}
                        strokeDashoffset={seg.dashOffset}
                        className="cursor-pointer transition-opacity hover:opacity-85"
                        onMouseEnter={() => setHoveredSev({ label: seg.label, count: seg.count, pct: seg.pct })}
                        onMouseLeave={() => setHoveredSev(null)}
                      />
                    )
                )}
              </svg>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-base font-bold text-white">
                  {hoveredSev ? hoveredSev.count : scopedAlerts.length}
                </span>
                <span className="text-[9px] uppercase tracking-wider text-slate-300">
                  {hoveredSev ? `${hoveredSev.label} · ${hoveredSev.pct}%` : "Items"}
                </span>
              </div>
            </div>

            <div className="grid w-full grid-cols-2 gap-2.5">
              {severityData.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onMouseEnter={() => setHoveredSev({ label: s.label, count: s.count, pct: s.pct })}
                  onMouseLeave={() => setHoveredSev(null)}
                  onClick={() => setSeverityFilter((cur) => (cur === s.label ? "All" : s.label))}
                  className={`rounded-lg border px-3 py-2 text-left transition ${
                    severityFilter === s.label
                      ? "border-sky-400 bg-slate-800"
                      : s.count === 0
                        ? "border-slate-800/70 bg-slate-950/45 opacity-70 hover:opacity-100"
                        : "border-slate-800 bg-slate-950/75 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className={`font-semibold ${s.badge}`}>{s.label}</span>
                    <span className="font-bold text-white">{s.count}</span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full"
                      style={{ width: `${Math.max(s.pct, s.count > 0 ? 8 : 0)}%`, backgroundColor: s.color }}
                    />
                  </div>
                </button>
              ))}
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-xs font-semibold uppercase tracking-wider text-white">Threat Categories Heat-Map</h2>
              <p className="text-[11px] text-slate-400">Density across advisories, CVEs, breaches, malware &amp; news</p>
            </div>
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => go("india-feed")}
                className="rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[10px] font-medium text-amber-300 hover:bg-slate-700"
              >
                India
              </button>
              <button
                type="button"
                onClick={() => go("global-feed")}
                className="rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[10px] font-medium text-sky-300 hover:bg-slate-700"
              >
                Global
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
            {topCategories.map((cat) => (
              <div
                key={cat.name}
                title={`${cat.name}: ${cat.count} items (${cat.pct}%)`}
                style={{
                  backgroundColor: cat.style.bg,
                  borderColor: cat.style.border,
                  color: cat.style.text,
                }}
                className="rounded-lg border px-3 py-2.5 transition hover:brightness-110"
              >
                <div className="truncate text-[11px] font-semibold">{cat.name}</div>
                <div className="mt-1 flex items-baseline justify-between">
                  <span className="text-base font-bold text-white">{cat.count}</span>
                  <span className="text-[10px] opacity-80">{cat.pct}%</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Lower Area: Workflow Shortcuts */}
      <div className="grid gap-2.5 sm:grid-cols-3 xl:grid-cols-6">
        {[
          { label: "Global Feed", sub: "International CTI", route: "global-feed" },
          { label: "India Feed", sub: "Regional & CERT-In", route: "india-feed" },
          { label: "Advisories", sub: "Official guidance", route: "certin" },
          { label: "Hunting Room", sub: "Pivot & investigate", route: "hunting-room" },
          { label: "Report Studio", sub: "Draft & export", route: "reports" },
          { label: "Feed Engine", sub: "Health & sync status", route: "feed-engine" },
        ].map((item) => (
          <button
            key={item.route}
            type="button"
            onClick={() => go(item.route)}
            className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-left transition hover:border-sky-500/50 hover:bg-slate-800/80"
          >
            <div className="text-xs font-semibold text-white">{item.label}</div>
            <div className="text-[10px] text-slate-400">{item.sub}</div>
          </button>
        ))}
      </div>

      {/* Prioritized Intelligence Alerts */}
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-white">High-Priority Intelligence Alerts</h2>

            <div
              ref={sevMenuRef}
              className="relative"
              onMouseEnter={() => setSevMenuOpen(true)}
              onMouseLeave={() => setSevMenuOpen(false)}
            >
              <button
                type="button"
                onClick={() => setSevMenuOpen((o) => !o)}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800 px-3 py-1 text-[11px] font-semibold text-sky-200 hover:border-sky-400/60"
              >
                <span>Severity: {severityFilter}</span>
                <span className="text-[9px]">▾</span>
              </button>
              {sevMenuOpen && (
                <div className="absolute left-0 z-40 mt-1 w-36 rounded-lg border border-slate-700 bg-slate-950 p-1 shadow-xl">
                  {(["All", "Critical", "High", "Medium", "Low"] as SeverityFilter[]).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => {
                        setSeverityFilter(sev);
                        setSevMenuOpen(false);
                      }}
                      className={`flex w-full items-center justify-between rounded-md px-2.5 py-1 text-left text-[11px] font-semibold ${
                        severityFilter === sev ? "bg-sky-600 text-white" : "text-slate-200 hover:bg-slate-800"
                      }`}
                    >
                      <span>{sev}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={() => go(geoScope === "india" ? "india-feed" : "global-feed")}
            className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-sky-300 hover:bg-slate-700"
          >
            Open {geoScope === "india" ? "India" : "Full"} Feed →
          </button>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2">Severity</th>
                <th className="px-3 py-2">Category</th>
                <th className="px-3 py-2">Source / Region</th>
                <th className="px-3 py-2">Intelligence Title</th>
                <th className="px-3 py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {priorityAlerts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-5 text-center text-slate-400">
                    No intelligence alerts matched the current date, severity, or scope filter.
                  </td>
                </tr>
              ) : (
                priorityAlerts.map((alert) => (
                  <tr key={alert.id} className="bg-slate-900/60 transition hover:bg-slate-800/70">
                    <td className="whitespace-nowrap px-3 py-2 align-middle">
                      <span
                        className={`inline-flex rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          alert.severity === "Critical"
                            ? "bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/40"
                            : alert.severity === "High"
                              ? "bg-amber-500/20 text-amber-200 ring-1 ring-amber-500/40"
                              : alert.severity === "Medium"
                                ? "bg-sky-500/20 text-sky-200 ring-1 ring-sky-500/40"
                                : "bg-teal-500/15 text-teal-200 ring-1 ring-teal-500/35"
                        }`}
                      >
                        {alert.severity}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 align-middle">
                      <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200">
                        {alert.category}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 align-middle">
                      <div className="font-medium text-slate-200">{alert.source}</div>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-400">
                        <span
                          className={`rounded px-1.5 py-0.5 font-semibold uppercase ${
                            alert.scope === "india"
                              ? "bg-amber-500/15 text-amber-300"
                              : "bg-sky-500/15 text-sky-300"
                          }`}
                        >
                          {alert.scope}
                        </span>
                        <span>{alert.time}</span>
                      </div>
                    </td>
                    <td className="px-3 py-2 align-middle font-medium text-slate-100">{alert.title}</td>
                    <td className="whitespace-nowrap px-3 py-2 align-middle text-right">
                      <div className="inline-flex gap-1.5 text-[11px]">
                        {alert.url ? (
                          <a
                            href={alert.url}
                            target="_blank"
                            rel="noreferrer"
                            className="rounded bg-sky-500/20 px-2 py-1 font-medium text-sky-200 hover:bg-sky-500/30"
                          >
                            Open
                          </a>
                        ) : (
                          <button
                            type="button"
                            onClick={() => go(alert.scope === "india" ? "india-feed" : "global-feed")}
                            className="rounded bg-sky-500/20 px-2 py-1 font-medium text-sky-200 hover:bg-sky-500/30"
                          >
                            Open
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setBookmarked((p) => ({ ...p, [alert.id]: !p[alert.id] }))}
                          className={`rounded px-2 py-1 font-medium ${
                            bookmarked[alert.id]
                              ? "bg-teal-500/25 text-teal-200"
                              : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                          }`}
                        >
                          {bookmarked[alert.id] ? "Saved" : "Save"}
                        </button>
                        <button
                          type="button"
                          onClick={() => go("hunting-room")}
                          className="rounded bg-slate-800 px-2 py-1 font-medium text-slate-200 hover:bg-slate-700"
                        >
                          Hunt
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
