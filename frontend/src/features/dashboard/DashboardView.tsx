import { useCallback, useEffect, useMemo, useState } from "react";
import type { AuthUser } from "../auth/types";

type GeoScope = "all" | "india" | "global";
type TimeWindow = "24h" | "72h";
type SeverityLevel = "Critical" | "High" | "Medium" | "Low";
type SeverityFilter = "All" | SeverityLevel;

export interface DashboardViewProps {
  currentUser: AuthUser;
  onNavigate?: (route: string) => void;
}

interface DashboardAlert {
  id: string;
  category: string;
  source: string;
  time: string;
  publishedAtMs: number;
  title: string;
  url?: string;
  severity: SeverityLevel;
  scope: "india" | "global";
  cveId?: string;
  isExploited?: boolean;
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

const SEVERITY_META: Record<
  SeverityLevel,
  { color: string; bg: string; border: string; label: string }
> = {
  Critical: {
    color: "#f43f5e",
    bg: "rgba(244, 63, 94, 0.14)",
    border: "rgba(244, 63, 94, 0.35)",
    label: "Critical",
  },
  High: {
    color: "#f59e0b",
    bg: "rgba(245, 158, 11, 0.14)",
    border: "rgba(245, 158, 11, 0.35)",
    label: "High",
  },
  Medium: {
    color: "#38bdf8",
    bg: "rgba(56, 189, 248, 0.14)",
    border: "rgba(56, 189, 248, 0.35)",
    label: "Medium",
  },
  Low: {
    color: "#10b981",
    bg: "rgba(16, 185, 129, 0.14)",
    border: "rgba(16, 185, 129, 0.35)",
    label: "Low",
  },
};

const SOURCE_COLORS = ["#10b981", "#14b8a6", "#38bdf8", "#f59e0b", "#64748b", "#334155"];

function normalizeSeverity(raw: unknown, title = ""): SeverityLevel {
  const s = String(raw ?? "").trim().toLowerCase();
  if (s === "critical" || s === "crit" || s === "p1") return "Critical";
  if (s === "high" || s === "p2") return "High";
  if (s === "medium" || s === "med" || s === "moderate" || s === "p3") return "Medium";
  if (s === "low" || s === "info" || s === "p4") return "Low";

  const t = title.toLowerCase();
  if (/(critical|zero-day|0-day|actively exploited|kev|rce|remote code execution|auth bypass|authentication bypass|unauthenticated)/.test(t)) {
    return "Critical";
  }
  if (/(high|ransomware|breach|exploit|apt|backdoor|trojan|malware|cert-in|vulnerability|flaw|cve-\d{4})/.test(t)) {
    return "High";
  }
  if (/(medium|phishing|advisory|patch|update|warning|botnet|ddos)/.test(t)) {
    return "Medium";
  }
  return "Low";
}

function normalizeCategory(rawCat: unknown, title: string): string {
  const c = String(rawCat ?? "").toLowerCase();
  const t = title.toLowerCase();
  if (c.includes("advis") || t.includes("cert-in") || t.includes("advisory")) return "Advisories";
  if (c.includes("vuln") || c.includes("cve") || /cve-\d{4}-\d+/i.test(title) || t.includes("flaw")) {
    return "Vulnerabilities";
  }
  if (c.includes("breach") || c.includes("ransom") || t.includes("ransomware") || t.includes("breach")) {
    return "Breach & Ransomware";
  }
  if (c.includes("malware") || c.includes("apt") || t.includes("malware") || t.includes("trojan") || t.includes("apt")) {
    return "Malware & APT";
  }
  if (c.includes("news")) return "News";
  return "Threat Research";
}

const DOMAIN_LABELS: Record<string, string> = {
  "cisa.gov": "CISA",
  "cert-in.org.in": "CERT-In",
  "bleepingcomputer.com": "BleepingComputer",
  "thehackernews.com": "The Hacker News",
  "securityweek.com": "SecurityWeek",
  "darkreading.com": "Dark Reading",
  "krebsonsecurity.com": "Krebs on Security",
  "therecord.media": "The Record",
  "threatpost.com": "Threatpost",
  "nvidia.com": "NVIDIA Security",
  "microsoft.com": "Microsoft MSRC",
  "msrc.microsoft.com": "Microsoft MSRC",
  "nvd.nist.gov": "NVD",
  "exploit-db.com": "Exploit-DB",
  "abuse.ch": "abuse.ch",
  "otx.alienvault.com": "AlienVault OTX",
  "unit42.paloaltonetworks.com": "Unit 42",
  "mandiant.com": "Mandiant",
  "talosintelligence.com": "Cisco Talos",
  "blog.talosintelligence.com": "Cisco Talos",
  "recordedfuture.com": "Recorded Future",
  "crowdstrike.com": "CrowdStrike",
  "sentinelone.com": "SentinelOne",
  "rapid7.com": "Rapid7",
  "tenable.com": "Tenable",
  "qualys.com": "Qualys",
  "fortinet.com": "FortiGuard",
  "checkpoint.com": "Check Point",
  "research.checkpoint.com": "Check Point",
  "securelist.com": "Kaspersky",
  "welivesecurity.com": "ESET",
  "gbhackers.com": "GBHackers",
  "cybersecuritynews.com": "CyberSecurity News",
  "hackread.com": "HackRead",
  "securityaffairs.com": "Security Affairs",
  "infosecurity-magazine.com": "Infosecurity Mag",
};

function extractSourceName(item: Record<string, unknown>, title = ""): string {
  const raw =
    item.source_name ??
    item.source_title ??
    item.feed_name ??
    item.publisher ??
    item.source ??
    "";
  const str = String(raw).trim();
  if (str && str.toLowerCase() !== "intel feed" && str.toLowerCase() !== "unknown") {
    return str;
  }
  const url = String(item.canonical_url ?? item.url ?? item.link ?? "");
  if (url) {
    try {
      const host = new URL(url).hostname.replace(/^www\./, "").toLowerCase();
      if (DOMAIN_LABELS[host]) return DOMAIN_LABELS[host];
      for (const [dom, label] of Object.entries(DOMAIN_LABELS)) {
        if (host.endsWith("." + dom)) return label;
      }
      if (host) {
        const parts = host.split(".");
        const base = parts.length >= 2 ? parts[parts.length - 2] : host;
        return base.charAt(0).toUpperCase() + base.slice(1);
      }
    } catch {
      // ignore invalid URL
    }
  }
  if (/cert-in/i.test(title)) return "CERT-In";
  if (/cisa/i.test(title)) return "CISA";
  if (/nvidia/i.test(title)) return "NVIDIA Security";
  return str || "Intel Feed";
}

function formatShortTime(ms: number): string {
  if (!ms || Number.isNaN(ms)) return "Recent";
  const d = new Date(ms);
  return d.toLocaleString("en-IN", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function DashboardView({ onNavigate }: DashboardViewProps) {
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [alerts, setAlerts] = useState<DashboardAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [lastSynced, setLastSynced] = useState<string>("--:--");

  const [timeWindow, setTimeWindow] = useState<TimeWindow>("72h");
  const [geoScope, setGeoScope] = useState<GeoScope>("all");
  const [sourceFilter, setSourceFilter] = useState<GeoScope>("all");
  const [hoveredSeverity, setHoveredSeverity] = useState<SeverityLevel | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerSeverity, setDrawerSeverity] = useState<SeverityFilter>("All");
  const [drawerSource, setDrawerSource] = useState<string>("All");

  const loadDashboardData = useCallback(async () => {
    setLoading(true);
    try {
      const [summaryRes, globalRes, feedsRes] = await Promise.all([
        fetch("/api/v1/dashboard/summary", { credentials: "include" }).catch(() => null),
        fetch("/api/v1/global-feed/items?limit=150", { credentials: "include" }).catch(() => null),
        fetch("/api/v1/feeds/items?limit=150", { credentials: "include" }).catch(() => null),
      ]);

      if (summaryRes && summaryRes.ok) {
        const payload = await summaryRes.json();
        const k = payload?.kpis ?? payload ?? {};
        setStats({
          registeredSources: Number(k.total_sources ?? 0),
          activeSources: Number(k.enabled_sources ?? 0),
          ingestedIntel: Number(k.total_intel_items ?? 0),
          trackedIocs: Number(k.total_iocs ?? 0),
          criticalAlerts: Number(k.critical_high_certin_advisories ?? k.high_critical_iocs ?? 0),
          openHunts: Number(k.open_hunts ?? k.open_tasks ?? 0),
          reportsPublished: Number(k.total_reports ?? 0),
          activeCorrelations: Number(k.total_correlations ?? 0),
        });
      }

      const rawItems: Record<string, unknown>[] = [];
      for (const res of [globalRes, feedsRes]) {
        if (res && res.ok) {
          const data = await res.json();
          const list = Array.isArray(data)
            ? data
            : Array.isArray(data?.items)
              ? data.items
              : Array.isArray(data?.data)
                ? data.data
                : [];
          rawItems.push(...list);
        }
      }

      const seen = new Set<string>();
      const parsed: DashboardAlert[] = [];
      for (const item of rawItems) {
        const id = String(item.id ?? item.item_id ?? item.url ?? item.title ?? Math.random());
        if (seen.has(id)) continue;
        seen.add(id);

        const title = String(item.title ?? item.headline ?? "Untitled Intelligence Item").trim();
        const source = extractSourceName(item, title);
        const rawDate = item.published_at ?? item.collected_at ?? item.created_at ?? item.ingested_at ?? item.date;
        const parsedMs = rawDate ? Date.parse(String(rawDate)) : Date.now();
        const publishedAtMs = Number.isNaN(parsedMs) ? Date.now() : parsedMs;

        const regionRaw = String(item.region ?? item.geo_scope ?? item.scope ?? "").toLowerCase();
        const isIndia =
          regionRaw.includes("india") ||
          regionRaw === "in" ||
          source.toLowerCase().includes("cert-in") ||
          title.toLowerCase().includes("india") ||
          title.toLowerCase().includes("cert-in");

        const cveMatch = title.match(/CVE-\d{4}-\d{4,7}/i);
        const certInMatch = title.match(/CI(?:VN|AD)-\d{4}-\d+/i);
        const isExploited = /exploit|zero-day|0-day|kev|actively|in the wild/i.test(title);

        parsed.push({
          id,
          title,
          source,
          category: normalizeCategory(item.category ?? item.threat_type ?? item.intel_type, title),
          severity: normalizeSeverity(item.severity_hint ?? item.severity ?? item.risk_level, title),
          scope: isIndia ? "india" : "global",
          publishedAtMs,
          time: formatShortTime(publishedAtMs),
          url: item.canonical_url ? String(item.canonical_url) : item.url ? String(item.url) : item.link ? String(item.link) : undefined,
          cveId: cveMatch ? cveMatch[0].toUpperCase() : certInMatch ? certInMatch[0].toUpperCase() : undefined,
          isExploited,
        });
      }

      parsed.sort((a, b) => b.publishedAtMs - a.publishedAtMs);
      setAlerts(parsed);
      setLastSynced(
        new Date().toLocaleTimeString("en-IN", {
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        }),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboardData();
  }, [loadDashboardData]);

  // Filtered by time window + geoScope
  const scopedAlerts = useMemo(() => {
    const now = Date.now();
    const cutoff = timeWindow === "24h" ? now - 24 * 3600 * 1000 : now - 72 * 3600 * 1000;
    return alerts.filter((a) => {
      if (geoScope !== "all" && a.scope !== geoScope) return false;
      // Keep items within cutoff; if dataset is slightly older, 72h includes all loaded
      if (timeWindow === "24h" && a.publishedAtMs < cutoff) return false;
      return true;
    });
  }, [alerts, timeWindow, geoScope]);

  const severityCounts = useMemo(() => {
    const counts: Record<SeverityLevel, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const a of scopedAlerts) counts[a.severity] += 1;
    return counts;
  }, [scopedAlerts]);

  const indiaCount = useMemo(() => scopedAlerts.filter((a) => a.scope === "india").length, [scopedAlerts]);
  const globalCount = useMemo(() => scopedAlerts.filter((a) => a.scope === "global").length, [scopedAlerts]);
  const highPriorityAlerts = useMemo(
    () => scopedAlerts.filter((a) => a.severity === "Critical" || a.severity === "High"),
    [scopedAlerts],
  );

  // Widget 1: Trending Exploited CVEs & Advisories
  const trendingCves = useMemo(() => {
    const scored = [...scopedAlerts].sort((a, b) => {
      const score = (x: DashboardAlert) =>
        (x.severity === "Critical" ? 100 : x.severity === "High" ? 50 : 10) +
        (x.isExploited ? 40 : 0) +
        (x.cveId ? 30 : 0) +
        (x.category === "Advisories" || x.category === "Vulnerabilities" ? 20 : 0);
      return score(b) - score(a);
    });
    return scored.slice(0, 4);
  }, [scopedAlerts]);

  // Widget 2: Intelligence Source Coverage
  const sourceCoverage = useMemo(() => {
    const list =
      sourceFilter === "all"
        ? scopedAlerts
        : scopedAlerts.filter((a) => a.scope === sourceFilter);
    const map = new Map<string, number>();
    for (const a of list) {
      map.set(a.source, (map.get(a.source) ?? 0) + 1);
    }
    const sorted = Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
    const top5 = sorted.slice(0, 5);
    const total = list.length || 1;
    const otherSourcesCount = Math.max(0, stats.registeredSources - top5.length);
    return { top5, total, otherSourcesCount };
  }, [scopedAlerts, sourceFilter, stats.registeredSources]);

  // Widget 4: Threat Categories Matrix
  const categoryMatrix = useMemo(() => {
    const order = [
      "Threat Research",
      "Advisories",
      "Vulnerabilities",
      "Breach & Ransomware",
      "Malware & APT",
      "News",
    ];
    const map = new Map<string, { total: number; crit: number; high: number }>();
    for (const name of order) map.set(name, { total: 0, crit: 0, high: 0 });
    for (const a of scopedAlerts) {
      const entry = map.get(a.category) ?? { total: 0, crit: 0, high: 0 };
      entry.total += 1;
      if (a.severity === "Critical") entry.crit += 1;
      if (a.severity === "High") entry.high += 1;
      map.set(a.category, entry);
    }
    const maxCount = Math.max(1, ...Array.from(map.values()).map((v) => v.total));
    return order.map((name) => {
      const v = map.get(name)!;
      const ratio = v.total / maxCount;
      return { name, ...v, ratio };
    });
  }, [scopedAlerts]);

  // Drawer filtered alerts
  const drawerAlerts = useMemo(() => {
    return highPriorityAlerts.filter((a) => {
      if (drawerSeverity !== "All" && a.severity !== drawerSeverity) return false;
      if (drawerSource !== "All" && a.source !== drawerSource) return false;
      return true;
    });
  }, [highPriorityAlerts, drawerSeverity, drawerSource]);

  const drawerSources = useMemo(() => {
    return Array.from(new Set(highPriorityAlerts.map((a) => a.source))).sort();
  }, [highPriorityAlerts]);

  // SVG Donut math
  const donutSegments = useMemo(() => {
    const total = scopedAlerts.length || 1;
    const radius = 52;
    const circumference = 2 * Math.PI * radius;
    const levels: SeverityLevel[] = ["Critical", "High", "Medium", "Low"];
    let offset = 0;
    return levels.map((level) => {
      const count = severityCounts[level];
      const pct = Math.round((count / total) * 100);
      const length = (count / total) * circumference;
      const seg = { level, count, pct, length, offset, circumference, radius };
      offset += length;
      return seg;
    });
  }, [severityCounts, scopedAlerts.length]);

  const cardStyle: React.CSSProperties = {
    background: "#0f172a",
    border: "1px solid rgba(148, 163, 184, 0.16)",
    borderRadius: "12px",
    padding: "1rem 1.15rem",
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1rem", paddingBottom: "1.5rem" }}>
      {/* 1. Slim 1-Line Command Bar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "0.75rem",
          padding: "0.55rem 0.9rem",
          borderRadius: "10px",
          background: "#0f172a",
          border: "1px solid rgba(148, 163, 184, 0.16)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", fontSize: "0.78rem", color: "#cbd5e1", fontWeight: 600 }}>
          <span
            style={{
              width: "8px",
              height: "8px",
              borderRadius: "50%",
              background: "#10b981",
              boxShadow: "0 0 8px rgba(16, 185, 129, 0.7)",
              display: "inline-block",
            }}
          />
          <span>SYNCED {lastSynced}</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", flexWrap: "wrap" }}>
          {/* 24H | 72H Toggle */}
          <div
            style={{
              display: "inline-flex",
              background: "#090e17",
              border: "1px solid rgba(148, 163, 184, 0.2)",
              borderRadius: "8px",
              padding: "2px",
            }}
          >
            {(["24h", "72h"] as TimeWindow[]).map((win) => (
              <button
                key={win}
                type="button"
                onClick={() => setTimeWindow(win)}
                style={{
                  padding: "0.24rem 0.6rem",
                  borderRadius: "6px",
                  border: "none",
                  fontSize: "0.72rem",
                  fontWeight: 700,
                  cursor: "pointer",
                  background: timeWindow === win ? "rgba(16, 185, 129, 0.18)" : "transparent",
                  color: timeWindow === win ? "#34d399" : "#94a3b8",
                }}
              >
                {win.toUpperCase()}
              </button>
            ))}
          </div>

          {/* Geo Scope */}
          <select
            aria-label="Filter feed scope"
            value={geoScope}
            onChange={(e) => setGeoScope(e.target.value as GeoScope)}
            style={{
              background: "#090e17",
              color: "#e2e8f0",
              border: "1px solid rgba(148, 163, 184, 0.22)",
              borderRadius: "8px",
              padding: "0.3rem 0.6rem",
              fontSize: "0.75rem",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            <option value="all">Feeds: All</option>
            <option value="india">Feeds: India</option>
            <option value="global">Feeds: Global</option>
          </select>

          <button
            type="button"
            onClick={() => void loadDashboardData()}
            disabled={loading}
            className="action-btn action-btn-secondary action-btn-compact"
            style={{ fontSize: "0.75rem", padding: "0.3rem 0.65rem" }}
          >
            {loading ? "Syncing..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* 2. 4 Compact KPI Cards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
          gap: "0.85rem",
        }}
      >
        {[
          {
            label: "ACTIVE INTEL",
            value: String(stats.ingestedIntel || scopedAlerts.length),
            sub: `${stats.activeSources} active / ${stats.registeredSources} sources`,
            accent: "#10b981",
          },
          {
            label: "CRITICAL & HIGH",
            value: String(highPriorityAlerts.length),
            sub: `${severityCounts.Critical} Critical · ${severityCounts.High} High`,
            accent: "#f43f5e",
          },
          {
            label: "INDIA VS GLOBAL",
            value: `${indiaCount} / ${globalCount}`,
            sub: "IN / GL stream ratio",
            accent: "#f59e0b",
          },
          {
            label: "OPERATIONS",
            value: `${stats.openHunts} Hunts · ${stats.reportsPublished} Reports`,
            sub: `${stats.trackedIocs} active IOCs`,
            accent: "#38bdf8",
          },
        ].map((kpi) => (
          <div
            key={kpi.label}
            style={{
              ...cardStyle,
              borderTop: `2px solid ${kpi.accent}`,
              padding: "0.85rem 1.05rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.3rem",
            }}
          >
            <span style={{ fontSize: "0.7rem", fontWeight: 700, letterSpacing: "0.08em", color: "#94a3b8" }}>
              {kpi.label}
            </span>
            <span style={{ fontSize: "1.45rem", fontWeight: 800, color: "#f8fafc", lineHeight: 1.15 }}>
              {kpi.value}
            </span>
            <span style={{ fontSize: "0.74rem", color: "#94a3b8" }}>{kpi.sub}</span>
          </div>
        ))}
      </div>

      {/* 3. 2x2 Analyst-First Grid */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(420px, 1fr))",
          gap: "0.95rem",
        }}
      >
        {/* Top-Left: Trending Exploited CVEs & Advisories */}
        <section style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.8rem" }}>
            <h3 style={{ margin: 0, fontSize: "0.78rem", fontWeight: 700, letterSpacing: "0.08em", color: "#e2e8f0" }}>
              TRENDING EXPLOITED CVEs &amp; ADVISORIES ({timeWindow.toUpperCase()})
            </h3>
            <button
              type="button"
              onClick={() => onNavigate?.("advisories")}
              style={{
                background: "none",
                border: "none",
                color: "#34d399",
                fontSize: "0.74rem",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Advisories →
            </button>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem" }}>
            {trendingCves.length === 0 ? (
              <div style={{ fontSize: "0.8rem", color: "#64748b", padding: "1.5rem 0", textAlign: "center" }}>
                No high-priority CVEs or advisories in this window.
              </div>
            ) : (
              trendingCves.map((item) => {
                const sev = SEVERITY_META[item.severity];
                return (
                  <div
                    key={item.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "0.75rem",
                      padding: "0.6rem 0.75rem",
                      borderRadius: "8px",
                      background: "rgba(15, 23, 42, 0.65)",
                      border: "1px solid rgba(148, 163, 184, 0.14)",
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexWrap: "wrap", marginBottom: "0.22rem" }}>
                        <span style={{ fontSize: "0.76rem", fontWeight: 700, color: "#f8fafc", fontFamily: "monospace" }}>
                          {item.cveId || item.source}
                        </span>
                        <span
                          style={{
                            fontSize: "0.66rem",
                            fontWeight: 700,
                            padding: "0.1rem 0.42rem",
                            borderRadius: "4px",
                            background: sev.bg,
                            color: sev.color,
                            border: `1px solid ${sev.border}`,
                            textTransform: "uppercase",
                          }}
                        >
                          {item.severity}
                        </span>
                        {item.isExploited && (
                          <span
                            style={{
                              fontSize: "0.64rem",
                              fontWeight: 700,
                              padding: "0.1rem 0.4rem",
                              borderRadius: "4px",
                              background: "rgba(245, 158, 11, 0.15)",
                              color: "#fbbf24",
                              border: "1px solid rgba(245, 158, 11, 0.35)",
                            }}
                          >
                            EXPLOITED
                          </span>
                        )}
                      </div>
                      <div
                        title={item.title}
                        style={{
                          fontSize: "0.78rem",
                          color: "#cbd5e1",
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {item.title}
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={() => onNavigate?.("hunting")}
                      style={{
                        padding: "0.28rem 0.65rem",
                        borderRadius: "6px",
                        border: "1px solid rgba(148, 163, 184, 0.25)",
                        background: "rgba(30, 41, 59, 0.85)",
                        color: "#e2e8f0",
                        fontSize: "0.72rem",
                        fontWeight: 600,
                        cursor: "pointer",
                        flexShrink: 0,
                      }}
                    >
                      Hunt
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* Top-Right: Intelligence Source Coverage */}
        <section style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem", marginBottom: "0.75rem" }}>
            <h3 style={{ margin: 0, fontSize: "0.78rem", fontWeight: 700, letterSpacing: "0.08em", color: "#e2e8f0" }}>
              INTELLIGENCE SOURCE COVERAGE
            </h3>
            <div style={{ display: "inline-flex", background: "#090e17", borderRadius: "6px", padding: "2px", border: "1px solid rgba(148, 163, 184, 0.18)" }}>
              {(["all", "india", "global"] as GeoScope[]).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setSourceFilter(f)}
                  style={{
                    padding: "0.18rem 0.5rem",
                    border: "none",
                    borderRadius: "4px",
                    fontSize: "0.68rem",
                    fontWeight: 600,
                    cursor: "pointer",
                    textTransform: "capitalize",
                    background: sourceFilter === f ? "rgba(16, 185, 129, 0.18)" : "transparent",
                    color: sourceFilter === f ? "#34d399" : "#94a3b8",
                  }}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>

          {/* Segmented 100% Coverage Bar */}
          <div
            style={{
              display: "flex",
              width: "100%",
              height: "8px",
              borderRadius: "999px",
              overflow: "hidden",
              background: "#1e293b",
              marginBottom: "0.9rem",
              gap: "2px",
            }}
          >
            {sourceCoverage.top5.map(([name, count], idx) => (
              <div
                key={name}
                title={`${name}: ${count}`}
                style={{
                  width: `${Math.max(4, (count / sourceCoverage.total) * 100)}%`,
                  background: SOURCE_COLORS[idx % SOURCE_COLORS.length],
                }}
              />
            ))}
          </div>

          {/* Top 5 Ranked List */}
          <div style={{ display: "flex", flexDirection: "column", gap: "0.58rem" }}>
            {sourceCoverage.top5.map(([name, count], idx) => {
              const max = sourceCoverage.top5[0]?.[1] || 1;
              const pct = Math.max(6, Math.round((count / max) * 100));
              return (
                <div key={name} style={{ display: "grid", gridTemplateColumns: "155px 1fr 40px", alignItems: "center", gap: "0.65rem" }}>
                  <span
                    title={name}
                    style={{
                      fontSize: "0.78rem",
                      color: "#cbd5e1",
                      whiteSpace: "nowrap",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                    }}
                  >
                    {idx + 1}. {name}
                  </span>
                  <div style={{ height: "6px", borderRadius: "999px", background: "#1e293b", overflow: "hidden" }}>
                    <div
                      style={{
                        width: `${pct}%`,
                        height: "100%",
                        borderRadius: "999px",
                        background: SOURCE_COLORS[idx % SOURCE_COLORS.length],
                      }}
                    />
                  </div>
                  <span style={{ fontSize: "0.76rem", fontWeight: 700, color: "#f8fafc", textAlign: "right", fontFamily: "monospace" }}>
                    {count}
                  </span>
                </div>
              );
            })}
          </div>

          <div
            style={{
              marginTop: "0.85rem",
              paddingTop: "0.6rem",
              borderTop: "1px solid rgba(148, 163, 184, 0.12)",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              fontSize: "0.73rem",
              color: "#64748b",
            }}
          >
            <span>Top 5 active publishers in current window</span>
            <span>{stats.activeSources || sourceCoverage.top5.length} active / {stats.registeredSources} configured</span>
          </div>
        </section>

        {/* Bottom-Left: Severity Distribution with Hover Tooltip */}
        <section style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.75rem" }}>
            <h3 style={{ margin: 0, fontSize: "0.78rem", fontWeight: 700, letterSpacing: "0.08em", color: "#e2e8f0" }}>
              SEVERITY DISTRIBUTION
            </h3>
            {hoveredSeverity ? (
              <span
                style={{
                  fontSize: "0.72rem",
                  fontWeight: 700,
                  padding: "0.18rem 0.55rem",
                  borderRadius: "6px",
                  background: SEVERITY_META[hoveredSeverity].bg,
                  color: SEVERITY_META[hoveredSeverity].color,
                  border: `1px solid ${SEVERITY_META[hoveredSeverity].border}`,
                }}
              >
                {hoveredSeverity}: {severityCounts[hoveredSeverity]} items (
                {Math.round((severityCounts[hoveredSeverity] / (scopedAlerts.length || 1)) * 100)}%)
              </span>
            ) : (
              <span style={{ fontSize: "0.72rem", color: "#64748b" }}>Hover slice or row for details</span>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-around", gap: "1rem", flexWrap: "wrap" }}>
            <div style={{ position: "relative", width: "140px", height: "140px" }}>
              <svg viewBox="0 0 140 140" width="140" height="140" style={{ transform: "rotate(-90deg)" }}>
                <circle cx="70" cy="70" r="52" fill="none" stroke="#1e293b" strokeWidth="16" />
                {donutSegments.map((seg) => (
                  <circle
                    key={seg.level}
                    cx="70"
                    cy="70"
                    r={seg.radius}
                    fill="none"
                    stroke={SEVERITY_META[seg.level].color}
                    strokeWidth={hoveredSeverity === seg.level ? "19" : "16"}
                    strokeDasharray={`${seg.length} ${seg.circumference}`}
                    strokeDashoffset={-seg.offset}
                    style={{ cursor: "pointer", transition: "stroke-width 0.15s ease" }}
                    onMouseEnter={() => setHoveredSeverity(seg.level)}
                    onMouseLeave={() => setHoveredSeverity(null)}
                    onClick={() => {
                      setDrawerSeverity(seg.level);
                      setDrawerOpen(true);
                    }}
                  />
                ))}
              </svg>
              <div
                style={{
                  position: "absolute",
                  inset: 0,
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  pointerEvents: "none",
                }}
              >
                <span style={{ fontSize: "1.35rem", fontWeight: 800, color: "#f8fafc" }}>{scopedAlerts.length}</span>
                <span style={{ fontSize: "0.68rem", color: "#94a3b8", textTransform: "uppercase" }}>Total</span>
              </div>
            </div>

            <div style={{ flex: 1, minWidth: "180px", display: "flex", flexDirection: "column", gap: "0.45rem" }}>
              {donutSegments.map((seg) => {
                const meta = SEVERITY_META[seg.level];
                const active = hoveredSeverity === seg.level;
                return (
                  <div
                    key={seg.level}
                    onMouseEnter={() => setHoveredSeverity(seg.level)}
                    onMouseLeave={() => setHoveredSeverity(null)}
                    onClick={() => {
                      setDrawerSeverity(seg.level);
                      setDrawerOpen(true);
                    }}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "0.35rem 0.6rem",
                      borderRadius: "6px",
                      cursor: "pointer",
                      background: active ? "rgba(30, 41, 59, 0.9)" : "transparent",
                      border: active ? `1px solid ${meta.border}` : "1px solid transparent",
                    }}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: "0.5rem", fontSize: "0.78rem", color: "#e2e8f0" }}>
                      <span style={{ width: "8px", height: "8px", borderRadius: "50%", background: meta.color }} />
                      {seg.level}
                    </span>
                    <span style={{ fontSize: "0.76rem", fontWeight: 700, color: "#f8fafc", fontFamily: "monospace" }}>
                      {seg.count} <span style={{ color: "#64748b", fontWeight: 500 }}>({seg.pct}%)</span>
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Bottom-Right: Threat Categories Matrix */}
        <section style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.75rem" }}>
            <h3 style={{ margin: 0, fontSize: "0.78rem", fontWeight: 700, letterSpacing: "0.08em", color: "#e2e8f0" }}>
              THREAT CATEGORIES MATRIX
            </h3>
            <span style={{ fontSize: "0.72rem", color: "#64748b" }}>Density &amp; severity hotspots</span>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: "0.55rem" }}>
            {categoryMatrix.map((cat) => {
              const alpha = (0.08 + cat.ratio * 0.22).toFixed(2);
              const bg =
                cat.crit > 0
                  ? `rgba(16, 185, 129, ${alpha})`
                  : cat.total > 0
                    ? `rgba(20, 184, 166, ${alpha})`
                    : "rgba(30, 41, 59, 0.45)";
              return (
                <div
                  key={cat.name}
                  style={{
                    background: bg,
                    border: "1px solid rgba(148, 163, 184, 0.16)",
                    borderRadius: "8px",
                    padding: "0.65rem 0.7rem",
                    display: "flex",
                    flexDirection: "column",
                    justifyContent: "space-between",
                    minHeight: "74px",
                  }}
                >
                  <span style={{ fontSize: "0.72rem", color: "#cbd5e1", fontWeight: 600, lineHeight: 1.25 }}>
                    {cat.name}
                  </span>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.3rem", marginTop: "0.4rem" }}>
                    <span style={{ fontSize: "1.1rem", fontWeight: 800, color: "#f8fafc" }}>{cat.total}</span>
                    <div style={{ display: "flex", gap: "0.25rem" }}>
                      {cat.crit > 0 && (
                        <span
                          style={{
                            fontSize: "0.64rem",
                            fontWeight: 700,
                            padding: "0.08rem 0.32rem",
                            borderRadius: "4px",
                            background: "rgba(244, 63, 94, 0.2)",
                            color: "#fda4af",
                          }}
                        >
                          C:{cat.crit}
                        </span>
                      )}
                      {cat.high > 0 && (
                        <span
                          style={{
                            fontSize: "0.64rem",
                            fontWeight: 700,
                            padding: "0.08rem 0.32rem",
                            borderRadius: "4px",
                            background: "rgba(245, 158, 11, 0.2)",
                            color: "#fcd34d",
                          }}
                        >
                          H:{cat.high}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {/* 4. Refined Collapsed High-Priority Alerts Action Bar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: "0.75rem",
          padding: "0.75rem 1.1rem",
          borderRadius: "10px",
          background: "rgba(15, 23, 42, 0.92)",
          border: "1px solid rgba(244, 63, 94, 0.32)",
          borderLeft: "3px solid #f43f5e",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", fontSize: "0.82rem", color: "#f8fafc", fontWeight: 600 }}>
          <span style={{ color: "#f43f5e" }}>⚠</span>
          <span>High-Priority Intelligence Alerts</span>
          <span style={{ color: "#64748b" }}>·</span>
          <span style={{ color: "#fda4af" }}>{severityCounts.Critical} Critical</span>
          <span style={{ color: "#64748b" }}>·</span>
          <span style={{ color: "#fcd34d" }}>{severityCounts.High} High</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <button
            type="button"
            onClick={() => {
              setDrawerSeverity("All");
              setDrawerOpen(true);
            }}
            style={{
              padding: "0.38rem 0.85rem",
              borderRadius: "7px",
              border: "1px solid rgba(148, 163, 184, 0.28)",
              background: "#1e293b",
              color: "#f8fafc",
              fontSize: "0.76rem",
              fontWeight: 700,
              cursor: "pointer",
            }}
          >
            View Alerts ({highPriorityAlerts.length})
          </button>
          <button
            type="button"
            onClick={() => onNavigate?.("global-feed")}
            style={{
              background: "none",
              border: "none",
              color: "#34d399",
              fontSize: "0.76rem",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Open Full Feed →
          </button>
        </div>
      </div>

      {/* 5. Slide-Over High-Priority Alerts Drawer */}
      {drawerOpen && (
        <div
          role="dialog"
          aria-label="High-Priority Intelligence Alerts"
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 1200,
            display: "flex",
            justifyContent: "flex-end",
            background: "rgba(2, 6, 23, 0.65)",
          }}
          onClick={() => setDrawerOpen(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "min(520px, 94vw)",
              height: "100%",
              background: "#0b1220",
              borderLeft: "1px solid rgba(148, 163, 184, 0.2)",
              display: "flex",
              flexDirection: "column",
              padding: "1.15rem",
              gap: "0.85rem",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div>
                <div style={{ fontSize: "0.95rem", fontWeight: 800, color: "#f8fafc" }}>
                  HIGH-PRIORITY ALERTS ({drawerAlerts.length})
                </div>
                <div style={{ fontSize: "0.72rem", color: "#94a3b8" }}>
                  {severityCounts.Critical} CRITICAL · {severityCounts.High} HIGH
                </div>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close alerts drawer"
                style={{
                  background: "#1e293b",
                  border: "1px solid rgba(148, 163, 184, 0.22)",
                  color: "#e2e8f0",
                  borderRadius: "6px",
                  width: "30px",
                  height: "30px",
                  cursor: "pointer",
                  fontWeight: 700,
                }}
              >
                ✕
              </button>
            </div>

            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <select
                value={drawerSeverity}
                onChange={(e) => setDrawerSeverity(e.target.value as SeverityFilter)}
                style={{
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid rgba(148, 163, 184, 0.22)",
                  borderRadius: "6px",
                  padding: "0.28rem 0.55rem",
                  fontSize: "0.74rem",
                }}
              >
                <option value="All">Severity: All</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
              </select>

              <select
                value={drawerSource}
                onChange={(e) => setDrawerSource(e.target.value)}
                style={{
                  background: "#0f172a",
                  color: "#e2e8f0",
                  border: "1px solid rgba(148, 163, 184, 0.22)",
                  borderRadius: "6px",
                  padding: "0.28rem 0.55rem",
                  fontSize: "0.74rem",
                  maxWidth: "220px",
                }}
              >
                <option value="All">Source: All</option>
                {drawerSources.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            <div style={{ flex: 1, overflowY: "auto", display: "flex", flexDirection: "column", gap: "0.6rem", paddingRight: "0.2rem" }}>
              {drawerAlerts.map((a) => {
                const sev = SEVERITY_META[a.severity];
                return (
                  <div
                    key={a.id}
                    style={{
                      background: "#0f172a",
                      border: "1px solid rgba(148, 163, 184, 0.16)",
                      borderLeft: `3px solid ${sev.color}`,
                      borderRadius: "8px",
                      padding: "0.75rem 0.85rem",
                      display: "flex",
                      flexDirection: "column",
                      gap: "0.45rem",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexWrap: "wrap" }}>
                        <span
                          style={{
                            fontSize: "0.65rem",
                            fontWeight: 700,
                            padding: "0.1rem 0.42rem",
                            borderRadius: "4px",
                            background: sev.bg,
                            color: sev.color,
                            textTransform: "uppercase",
                          }}
                        >
                          {a.severity}
                        </span>
                        <span style={{ fontSize: "0.7rem", color: "#94a3b8" }}>{a.category}</span>
                        <span style={{ fontSize: "0.7rem", color: "#64748b" }}>· {a.source}</span>
                      </div>
                      <span style={{ fontSize: "0.68rem", color: "#64748b" }}>{a.time}</span>
                    </div>

                    <div style={{ fontSize: "0.8rem", color: "#f1f5f9", fontWeight: 600, lineHeight: 1.4 }}>
                      {a.title}
                    </div>

                    <div style={{ display: "flex", gap: "0.45rem", justifyContent: "flex-end" }}>
                      {a.url && (
                        <a
                          href={a.url}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            padding: "0.24rem 0.6rem",
                            borderRadius: "5px",
                            border: "1px solid rgba(148, 163, 184, 0.24)",
                            color: "#cbd5e1",
                            fontSize: "0.72rem",
                            textDecoration: "none",
                            fontWeight: 600,
                          }}
                        >
                          Open
                        </a>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerOpen(false);
                          onNavigate?.("hunting");
                        }}
                        style={{
                          padding: "0.24rem 0.6rem",
                          borderRadius: "5px",
                          border: "1px solid rgba(16, 185, 129, 0.35)",
                          background: "rgba(16, 185, 129, 0.14)",
                          color: "#34d399",
                          fontSize: "0.72rem",
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        Hunt
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
