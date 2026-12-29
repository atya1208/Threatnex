import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { IconClose, IconDatabase, IconShield } from "../../components/ui/Icons";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import { extractSafeApiError } from "../../lib/errorSafety";
import type { AuthUser } from "../auth/types";
import { DashboardSectionsGrid } from "./DashboardSectionsGrid";
import { IntelFilterBar, type IntelFilterScope } from "./IntelFilterBar";
import { SwitchableChartCard } from "./SwitchableChartCard";
import { ThreatWorldMap, type MapThreatItem } from "./ThreatWorldMap";
import { TodayBriefCard } from "./TodayBriefCard";

interface DashboardSummary {
  kpis: {
    total_users: number;
    active_users: number;
    active_sessions: number;
    audit_events_last_7d: number;
    open_tasks: number;
    high_priority_tasks: number;
    total_notes: number;
    total_sources: number;
    enabled_sources: number;
    total_intel_items: number;
    failing_sources: number;
    total_certin_advisories: number;
    critical_high_certin_advisories: number;
    global_feed_items: number;
    stale_sources: number;
    processed_intel_items: number;
    pending_processing_items: number;
    total_correlations: number;
    duplicate_links: number;
    total_bookmarks: number;
    archived_bookmarks: number;
    total_iocs: number;
    high_critical_iocs: number;
    total_import_batches: number;
    warning_iocs: number;
    non_routable_iocs: number;
    enriched_iocs: number;
    enrichment_failures: number;
    high_risk_iocs: number;
    unknown_risk_iocs: number;
    total_threat_actors: number;
    active_threat_actors: number;
    total_malware_families: number;
    active_malware_families: number;
    total_campaigns: number;
    active_campaigns: number;
    total_vulnerabilities: number;
    kev_vulnerabilities: number;
    total_reports: number;
    approved_reports: number;
    total_hunt_cases: number;
    active_hunt_cases: number;
    open_recommendations: number;
    converted_recommendations: number;
    enabled_providers: number;
    degraded_providers: number;
    mapped_mitre_techniques: number;
    total_entity_correlations: number;
    confirmed_entity_correlations: number;
    ai_drafts_pending_review: number;
    local_ai_status: string;
    stix_exchange_runs_total: number;
    unread_notifications: number;
    total_detection_rules: number;
  };
  recent_audit_events: Array<{
    id: string;
    action: string;
    actor_user_id: string | null;
    target_type: string;
    target_id: string | null;
    details: Record<string, unknown>;
    created_at: string;
  }>;
  audit_restricted: boolean;
  system: {
    version: string;
    database_status: string;
    database_latency_ms: number | null;
    schema_head: string | null;
    total_migrations: number;
  };
  generated_at_utc?: string;
}

interface DashboardViewProps {
  currentUser: AuthUser | null;
  onNavigate?: (route: string) => void;
}

type DrawerType = "audit" | "schema" | "health" | null;

function clampPct(part: number, total: number): number {
  if (total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((part / total) * 100)));
}

function heatLevel(val: number, max: number): number {
  if (val <= 0 || max <= 0) return 0;
  const ratio = val / max;
  if (ratio < 0.25) return 1;
  if (ratio < 0.5) return 2;
  if (ratio < 0.78) return 3;
  return 4;
}

function QuickJump({
  label,
  route,
  onNavigate,
}: {
  label: string;
  route: string;
  onNavigate?: (route: string) => void;
}) {
  if (!onNavigate) return null;
  return (
    <button
      type="button"
      className="action-btn action-btn-secondary action-btn-compact"
      onClick={() => onNavigate(route)}
    >
      {label}
    </button>
  );
}

export function DashboardView({ currentUser, onNavigate }: DashboardViewProps) {
  const isMountedRef = useRef(true);
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [topRecs, setTopRecs] = useState<
    Array<{ id: string; title: string; category: string; relevance_score: number; confidence: number }>
  >([]);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [drawer, setDrawer] = useState<DrawerType>(null);
  const [dashboardTab, setDashboardTab] = useState<"start" | "dashboard">("start");
  const [heroQuery, setHeroQuery] = useState("");
  const [heroBusy, setHeroBusy] = useState(false);
  const [heroError, setHeroError] = useState<string | null>(null);
  const [heroResults, setHeroResults] = useState<MapThreatItem[] | null>(null);
  const [mapThreats, setMapThreats] = useState<MapThreatItem[]>([]);
  const [priorityQueue, setPriorityQueue] = useState<MapThreatItem[]>([]);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [dashTab, setDashTab] = useState<"overview" | "heatmap">("overview");
  const [intelFilter, setIntelFilter] = useState<IntelFilterScope>("all");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!drawer) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDrawer(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawer]);

  const loadSummary = useCallback(async () => {
    if (!currentUser) {
      setData(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/dashboard/summary`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`Dashboard request failed (HTTP ${resp.status}).`);
      }
      const json = (await resp.json()) as DashboardSummary;
      if (!isMountedRef.current) return;
      setData(json);
      try {
        const recResp = await globalThis.fetch(
          `${apiBaseUrl}/recommendations?decision_state=active&limit=3`,
          { method: "GET", headers: { Accept: "application/json" }, credentials: "include" }
        );
        if (recResp.ok) {
          const recBody = (await recResp.json()) as {
            items?: Array<{
              id: string;
              title: string;
              category: string;
              relevance_score: number;
              confidence: number;
            }>;
          };
          if (isMountedRef.current && Array.isArray(recBody.items)) {
            setTopRecs(recBody.items.slice(0, 3));
          }
        }
      } catch {
        // Optional widget failure must not break Dashboard summary
      }
      // Best-effort load of regional map signals & priority queue via offline intel search
      try {
        const intelResp = await globalThis.fetch(`${apiBaseUrl}/ai/query-intel`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          credentials: "include",
          body: JSON.stringify({ query: "latest intel cert-in india critical", limit: 24 }),
        });
        if (intelResp.ok) {
          const intelBody = (await intelResp.json()) as { results?: MapThreatItem[] };
          if (isMountedRef.current && Array.isArray(intelBody.results)) {
            setMapThreats(intelBody.results);
            const prio = intelBody.results
              .filter((r) => ["critical", "high"].includes((r.severity || "").toLowerCase()))
              .slice(0, 5);
            setPriorityQueue(prio.length > 0 ? prio : intelBody.results.slice(0, 5));
          }
        }
      } catch {
        // Optional map/queue failure must not break Dashboard summary
      }
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setData(null);
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Dashboard request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load analyst dashboard."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser]);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  const metrics = useMemo(() => {
    if (!data) return null;
    const k = data.kpis;
    const healthySources = Math.max(0, k.enabled_sources - k.failing_sources);

    const ringData = [
      { name: "Processed", value: Math.max(0, k.processed_intel_items), color: "#34d399" },
      { name: "Pending", value: Math.max(0, k.pending_processing_items), color: "#fbbf24" },
      { name: "CERT-In", value: Math.max(0, k.total_certin_advisories), color: "#fb7185" },
      { name: "IOCs", value: Math.max(0, k.total_iocs), color: "#a78bfa" },
    ];
    const ringTotal = ringData.reduce((acc, item) => acc + item.value, 0);
    const chartRingData =
      ringTotal > 0 ? ringData : [{ name: "No data", value: 1, color: "rgba(148,163,184,0.22)" }];

    const trendData = [
      { stage: "Sources", value: k.enabled_sources },
      { stage: "Intel", value: k.total_intel_items },
      { stage: "Processed", value: k.processed_intel_items },
      { stage: "IOCs", value: k.total_iocs },
      { stage: "Entities", value: k.total_threat_actors + k.total_malware_families + k.total_campaigns },
      { stage: "Hunts", value: k.total_hunt_cases },
      { stage: "Reports", value: k.total_reports },
    ];
    const peakPoint = trendData.reduce(
      (best, cur) => (cur.value > best.value ? cur : best),
      trendData[0]
    );

    const heatRows = [
      {
        label: "Feed",
        cells: [k.enabled_sources, k.total_intel_items, k.processed_intel_items, k.global_feed_items],
      },
      {
        label: "IOC",
        cells: [k.total_iocs, k.enriched_iocs, k.high_critical_iocs, k.high_risk_iocs],
      },
      {
        label: "Intel",
        cells: [k.total_threat_actors, k.total_malware_families, k.total_campaigns, k.kev_vulnerabilities],
      },
      {
        label: "Ops",
        cells: [k.open_tasks, k.active_hunt_cases, k.total_reports, k.total_detection_rules],
      },
    ];
    const heatMax = Math.max(1, ...heatRows.flatMap((row) => row.cells));

    const allocationBars = [
      {
        label: "Source Health",
        value: `${healthySources}/${k.enabled_sources}`,
        pct: clampPct(healthySources, k.enabled_sources),
        color: "#34d399",
      },
      {
        label: "Processing Rate",
        value: `${k.processed_intel_items}/${k.total_intel_items}`,
        pct: clampPct(k.processed_intel_items, k.total_intel_items),
        color: "#22d3ee",
      },
      {
        label: "IOC Enrichment",
        value: `${k.enriched_iocs}/${k.total_iocs}`,
        pct: clampPct(k.enriched_iocs, k.total_iocs),
        color: "#a78bfa",
      },
      {
        label: "Report Approval",
        value: `${k.approved_reports}/${k.total_reports}`,
        pct: clampPct(k.approved_reports, k.total_reports),
        color: "#fb7185",
      },
      {
        label: "Active Hunts",
        value: `${k.active_hunt_cases}/${k.total_hunt_cases}`,
        pct: clampPct(k.active_hunt_cases, k.total_hunt_cases),
        color: "#fbbf24",
      },
    ];

    const milestones = [
      {
        label: "Threat Entities & CVEs",
        total: k.total_threat_actors + k.total_malware_families + k.total_campaigns + k.total_vulnerabilities,
        active: k.active_threat_actors + k.active_malware_families + k.active_campaigns + k.kev_vulnerabilities,
        color: "#a78bfa",
      },
      {
        label: "Correlations Confirmed",
        total: k.total_entity_correlations,
        active: k.confirmed_entity_correlations,
        color: "#22d3ee",
      },
      {
        label: "Topics Converted",
        total: k.open_recommendations + k.converted_recommendations,
        active: k.converted_recommendations,
        color: "#34d399",
      },
      {
        label: "Providers Healthy",
        total: k.enabled_providers,
        active: Math.max(0, k.enabled_providers - k.degraded_providers),
        color: "#fbbf24",
      },
    ];

    return {
      healthySources,
      chartRingData,
      ringData,
      trendData,
      peakPoint,
      heatRows,
      heatMax,
      allocationBars,
      milestones,
    };
  }, [data]);

  const handleHeroSearch = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = heroQuery.trim();
    if (!trimmed || !currentUser) return;
    setHeroBusy(true);
    setHeroError(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ai/query-intel`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "include",
        body: JSON.stringify({ query: trimmed, limit: 15 }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) {
        throw new Error(extractSafeApiError(body, resp.status, "Global search"));
      }
      setHeroResults(((body as { results?: MapThreatItem[] })?.results ?? []).slice(0, 15));
    } catch (err: unknown) {
      setHeroError(err instanceof Error ? err.message : "Unable to run global search.");
    } finally {
      setHeroBusy(false);
    }
  };

  const handleSyncAll = async () => {
    setSyncNotice("Refreshing dashboard telemetry...");
    await loadSummary();
    setSyncNotice("Dashboard synced.");
  };

  return (
    <section className="bento-dashboard" aria-labelledby="dashboard-heading">
      <div className="tnx-dash-tabs" role="tablist" aria-label="Workbench view mode">
        <button
          type="button"
          role="tab"
          aria-selected={dashboardTab === "start"}
          className={`tnx-dash-tab${dashboardTab === "start" ? " tnx-dash-tab-active" : ""}`}
          onClick={() => setDashboardTab("start")}
        >
          Start
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={dashboardTab === "dashboard"}
          className={`tnx-dash-tab${dashboardTab === "dashboard" ? " tnx-dash-tab-active" : ""}`}
          onClick={() => setDashboardTab("dashboard")}
        >
          Dashboard
        </button>
      </div>

      {dashboardTab === "start" ? (
        <div className="tnx-start-workbench">
          <div className="tnx-start-center">
            <h2 id="dashboard-heading" className="tnx-start-title">
              THREATNEX Command Center
            </h2>
            <p className="tnx-start-subtitle">
              Unified search across IOCs, CERT-In advisories, feeds, CVEs, and active hunts.
            </p>
            <form className="tnx-start-search" onSubmit={(e) => void handleHeroSearch(e)}>
              <input
                type="search"
                className="tnx-start-input"
                placeholder="Search IP, Domain, Hash, CVE, Threat Actor, or CERT-In Advisory..."
                aria-label="Unified threat search"
                value={heroQuery}
                onChange={(e) => setHeroQuery(e.target.value)}
              />
              <button type="submit" className="tnx-start-submit" disabled={heroBusy}>
                {heroBusy ? "Searching..." : "Search"}
              </button>
            </form>
            {heroError && (
              <div className="error-box" role="alert" style={{ width: "100%", maxWidth: "740px" }}>
                {heroError}
              </div>
            )}
            {heroResults && heroResults.length > 0 && (
              <div className="sub-card" style={{ width: "100%", maxWidth: "740px", textAlign: "left" }}>
                <h3 className="sub-card-title">Search Results ({heroResults.length})</h3>
                <ul className="revision-list">
                  {heroResults.map((res, idx) => (
                    <li key={`${res.id}-${idx}`} className="revision-item">
                      <a href={res.route} className="mono-strong" style={{ textDecoration: "none" }}>
                        {res.title}
                      </a>
                      <div className="revision-meta">
                        {res.entity_type} · {res.region} · {res.severity}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="tnx-start-chips" role="group" aria-label="Quick actions">
              <a href="#/hunting-room" className="tnx-start-chip">Open Hunt Queue</a>
              <a href="#/iocs" className="tnx-start-chip">Search IOC</a>
              <a href="#/certin" className="tnx-start-chip">View Advisories</a>
              <a href="#/reports" className="tnx-start-chip">Create Report</a>
              <a href="#/feeds" className="tnx-start-chip">Open Feeds</a>
            </div>
          </div>

          <nav className="tnx-start-rail" aria-label="Quick launch">
            <a href="#/dashboard" className="tnx-rail-btn">
              <span className="tnx-rail-circle">⌂</span>
              <span>Home</span>
            </a>
            <a href="#/hunting-room" className="tnx-rail-btn">
              <span className="tnx-rail-circle">⌖</span>
              <span>Hunting</span>
            </a>
            <a href="#/feeds" className="tnx-rail-btn">
              <span className="tnx-rail-circle">◉</span>
              <span>Feeds</span>
            </a>
            <a href="#/reports" className="tnx-rail-btn">
              <span className="tnx-rail-circle">▤</span>
              <span>Reports</span>
            </a>
          </nav>
        </div>
      ) : (
      <>
      <div className="bento-card bento-header-card">
        <div className="status-header bento-header-inner">
          <div>
            <h2 id="dashboard-heading" className="panel-title">
              Dashboard
            </h2>
            <p className="panel-subtitle">
              Monitor priority intelligence, review developments across global and India-specific sources, and act on items requiring analyst attention.
            </p>
          </div>
          {currentUser && data && (
            <div className="action-row">
              <button
                type="button"
                className="btn-neon btn-neon-emerald"
                onClick={() => setDrawer("health")}
                aria-label="Open Feed Health details"
              >
                <span>Feed Health</span>
                <span className="tiny-pill tiny-pill-muted">
                  {data.kpis.failing_sources > 0 ? "Attention" : "Healthy"}
                </span>
              </button>
              <button
                type="button"
                className="btn-neon btn-neon-rose"
                onClick={() => setDrawer("audit")}
              >
                <IconShield size={14} />
                <span>Audit Events</span>
                <span className="tiny-pill tiny-pill-muted">
                  {data.audit_restricted ? "Restricted" : data.kpis.audit_events_last_7d}
                </span>
              </button>
              <button
                type="button"
                className="btn-neon btn-neon-indigo"
                onClick={() => setDrawer("schema")}
              >
                <IconDatabase size={14} />
                <span>Schema Status</span>
                <span className="tiny-pill tiny-pill-muted">
                  {data.system.database_status}
                </span>
              </button>
              <button
                type="button"
                className="btn-neon btn-neon-cyan"
                onClick={() => void loadSummary()}
                disabled={loading}
              >
                {loading ? "Loading..." : "Refresh Dashboard"}
              </button>
            </div>
          )}
          {currentUser && !data && (
            <button
              type="button"
              className="btn-neon btn-neon-cyan"
              onClick={() => void loadSummary()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh Dashboard"}
            </button>
          )}
        </div>
      </div>

      {!currentUser && (
        <div className="bento-card">
          <EmptyState
            title="Sign in required"
            description="Sign in to view organization KPIs and recent activity."
          />
        </div>
      )}

      {errorMessage && (
        <div className="bento-card">
          <ErrorBanner
            title="Dashboard Error"
            message={errorMessage}
            onRetry={() => void loadSummary()}
          />
        </div>
      )}

      {loading && !data && (
        <div className="bento-card">
          <LoadingSkeleton rows={4} label="Loading dashboard metrics..." />
        </div>
      )}

      {data && metrics && (
        <>
          {/* Row 1: Flow & Allocation */}
          <div className="bento-row-1" aria-label="Flow and Allocation">
            <div className="bento-card bento-glow-emerald">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Sources &amp; Feeds</h3>
                <span className="tiny-pill tiny-pill-muted">Live Feed</span>
              </div>
              <ul className="bento-source-list">
                <li>
                  <span>Enabled Sources</span>
                  <strong className="mono-strong">{data.kpis.enabled_sources}</strong>
                </li>
                <li>
                  <span>Failing Sources</span>
                  <strong className="mono-strong text-rose-400">{data.kpis.failing_sources}</strong>
                </li>
                <li>
                  <span>Stale Sources</span>
                  <strong className="mono-strong text-amber-400">{data.kpis.stale_sources}</strong>
                </li>
                <li>
                  <span>Global Feed Items</span>
                  <strong className="mono-strong">{data.kpis.global_feed_items}</strong>
                </li>
                <li>
                  <span>CERT-In Advisories</span>
                  <strong className="mono-strong">{data.kpis.total_certin_advisories}</strong>
                </li>
              </ul>
              <div className="action-row">
                <QuickJump label="Sources" route="sources" onNavigate={onNavigate} />
                <QuickJump label="Feeds" route="feeds" onNavigate={onNavigate} />
                <QuickJump label="CERT-In" route="certin" onNavigate={onNavigate} />
              </div>
            </div>

            <div className="bento-card bento-ring-card bento-glow-cyan">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Intelligence Allocation</h3>
                <span className="tiny-pill">Live Ring</span>
              </div>
              <div className="bento-chart-box bento-ring-wrap">
                <ResponsiveContainer width="100%" height={240} minWidth={200} minHeight={240}>
                  <PieChart>
                    <Pie
                      data={metrics.chartRingData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={64}
                      outerRadius={92}
                      paddingAngle={3}
                      stroke="none"
                    >
                      {metrics.chartRingData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "rgba(15, 23, 42, 0.92)",
                        borderColor: "rgba(148, 163, 184, 0.3)",
                        borderRadius: 10,
                        fontSize: 12,
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="bento-ring-center">
                  <span className="bento-ring-num">{data.kpis.total_intel_items}</span>
                  <span className="bento-ring-label">Intel Items</span>
                </div>
              </div>
              <div className="bento-ring-legend">
                {metrics.ringData.map((item) => (
                  <span key={item.name} className="bento-legend-chip">
                    <i style={{ backgroundColor: item.color }} aria-hidden="true" />
                    {item.name}: <strong>{item.value}</strong>
                  </span>
                ))}
              </div>
            </div>

            <div className="bento-card bento-glow-violet">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Pipeline Coverage</h3>
                <span className="tiny-pill tiny-pill-muted">Progress</span>
              </div>
              <div className="bento-progress-list">
                {metrics.allocationBars.map((bar) => (
                  <div key={bar.label} className="bento-progress-item">
                    <div className="bento-progress-top">
                      <span>{bar.label}</span>
                      <span className="mono-strong">
                        {bar.value} ({bar.pct}%)
                      </span>
                    </div>
                    <div className="bento-progress-track">
                      <div
                        className="bento-progress-fill"
                        style={{ width: `${bar.pct}%`, backgroundColor: bar.color }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Row 2: 3-Column Analytics */}
          <div className="bento-row-2" aria-label="Analytics Row">
            <div className="bento-card">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Pipeline Trend</h3>
                <span className="revision-meta">7-Day Threat Intake Trend</span>
                <span className="tiny-pill">
                  Peak: {metrics.peakPoint.stage} ({metrics.peakPoint.value})
                </span>
              </div>
              <div className="bento-chart-box">
                <ResponsiveContainer width="100%" height={240} minWidth={200} minHeight={240}>
                  <AreaChart data={metrics.trendData} margin={{ top: 12, right: 12, left: -16, bottom: 0 }}>
                    <defs>
                      <linearGradient id="bentoTrendGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#34d399" stopOpacity={0.42} />
                        <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.14)" />
                    <XAxis dataKey="stage" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "rgba(15, 23, 42, 0.92)",
                        borderColor: "rgba(52, 211, 153, 0.35)",
                        borderRadius: 10,
                        fontSize: 12,
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="value"
                      stroke="#34d399"
                      strokeWidth={2.2}
                      fill="url(#bentoTrendGrad)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bento-card">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Activity Heatmap Matrix</h3>
                <span className="tiny-pill tiny-pill-muted">Live Intensity</span>
              </div>
              <div className="bento-heatmap">
                {metrics.heatRows.map((row) => (
                  <div key={row.label} className="bento-heat-row">
                    <span className="bento-heat-label">{row.label}</span>
                    <div className="bento-heat-cells">
                      {row.cells.map((val, idx) => (
                        <span
                          key={`${row.label}-${idx}`}
                          className={`bento-heat-cell bento-heat-${heatLevel(val, metrics.heatMax)}`}
                          title={`${row.label}: ${val}`}
                        >
                          {val}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bento-card">
              <div className="bento-card-head">
                <h3 className="sub-card-title">Milestones &amp; Readiness</h3>
                <span className="tiny-pill tiny-pill-muted">Stacked</span>
              </div>
              <div className="bento-progress-list">
                {metrics.milestones.map((m) => {
                  const pct = clampPct(m.active, m.total);
                  return (
                    <div key={m.label} className="bento-progress-item">
                      <div className="bento-progress-top">
                        <span>{m.label}</span>
                        <span className="mono-strong">
                          {m.active}/{m.total}
                        </span>
                      </div>
                      <div className="bento-progress-track">
                        <div
                          className="bento-progress-fill"
                          style={{ width: `${pct}%`, backgroundColor: m.color }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Row 3: Timeline Swimlane */}
          <div className="bento-card" aria-label="Operational Timeline">
            <div className="bento-card-head">
              <h3 className="sub-card-title">Operational Timeline &amp; Sync Swimlane</h3>
              <span className="tiny-pill tiny-pill-muted">Live Queue</span>
            </div>
            <div className="bento-timeline">
              {[
                {
                  title: "Feed Syncs",
                  detail: `${metrics.healthySources} healthy · ${data.kpis.failing_sources} failing · ${data.kpis.stale_sources} stale`,
                  route: "sources",
                  color: "#34d399",
                },
                {
                  title: "CERT-In Alerts",
                  detail: `${data.kpis.critical_high_certin_advisories} critical/high of ${data.kpis.total_certin_advisories}`,
                  route: "certin",
                  color: "#fb7185",
                },
                {
                  title: "Open Hunts & Tasks",
                  detail: `${data.kpis.active_hunt_cases} active hunts · ${data.kpis.open_tasks} open tasks`,
                  route: "hunting-room",
                  color: "#fbbf24",
                },
                {
                  title: "AI Drafts & Topics",
                  detail: `${data.kpis.ai_drafts_pending_review} AI drafts · ${data.kpis.open_recommendations} topics`,
                  route: "ai-assistant",
                  color: "#22d3ee",
                },
                {
                  title: "Handovers & Rules",
                  detail: `${data.kpis.total_detection_rules} rules · Local AI: ${data.kpis.local_ai_status}`,
                  route: "handovers",
                  color: "#a78bfa",
                },
              ].map((lane) => (
                <button
                  key={lane.title}
                  type="button"
                  className="bento-timeline-item"
                  style={{ borderTopColor: lane.color }}
                  onClick={() => onNavigate?.(lane.route)}
                >
                  <span className="bento-timeline-title" style={{ color: lane.color }}>
                    {lane.title}
                  </span>
                  <span className="bento-timeline-detail">{lane.detail}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Collapsible Complete KPI Index & Top Recommended Topics */}
          <details className="bento-card bento-details">
            <summary className="bento-details-summary">
              <span>Full KPI Telemetry Index &amp; Top Recommended Topics</span>
              <span className="tiny-pill tiny-pill-muted">Expand</span>
            </summary>
            <div className="bento-details-body">
              <div className="meta-grid">
                <div className="meta-item"><dt>Total Users</dt><dd>{data.kpis.total_users}</dd></div>
                <div className="meta-item"><dt>Active Users</dt><dd>{data.kpis.active_users}</dd></div>
                <div className="meta-item"><dt>Active Sessions</dt><dd>{data.kpis.active_sessions}</dd></div>
                <div className="meta-item"><dt>Audit Events (7d)</dt><dd>{data.audit_restricted ? "Restricted" : data.kpis.audit_events_last_7d}</dd></div>
                <div className="meta-item"><dt>Open Tasks</dt><dd>{data.kpis.open_tasks}</dd></div>
                <div className="meta-item"><dt>High-Priority Tasks</dt><dd>{data.kpis.high_priority_tasks}</dd></div>
                <div className="meta-item"><dt>Analyst Notes</dt><dd>{data.kpis.total_notes}</dd></div>
                <div className="meta-item"><dt>Total Sources</dt><dd>{data.kpis.total_sources}</dd></div>
                <div className="meta-item"><dt>Intel Items</dt><dd>{data.kpis.total_intel_items}</dd></div>
                <div className="meta-item"><dt>Processed Items</dt><dd>{data.kpis.processed_intel_items}</dd></div>
                <div className="meta-item"><dt>Pending Processing</dt><dd>{data.kpis.pending_processing_items}</dd></div>
                <div className="meta-item"><dt>Correlations</dt><dd>{data.kpis.total_correlations}</dd></div>
                <div className="meta-item"><dt>Duplicate Links</dt><dd>{data.kpis.duplicate_links}</dd></div>
                <div className="meta-item"><dt>Bookmarks</dt><dd>{data.kpis.total_bookmarks}</dd></div>
                <div className="meta-item"><dt>Archived Bookmarks</dt><dd>{data.kpis.archived_bookmarks}</dd></div>
                <div className="meta-item"><dt>Total IOCs</dt><dd>{data.kpis.total_iocs}</dd></div>
                <div className="meta-item"><dt>High/Critical IOCs</dt><dd>{data.kpis.high_critical_iocs}</dd></div>
                <div className="meta-item"><dt>Threat Actors</dt><dd>{data.kpis.total_threat_actors}</dd></div>
                <div className="meta-item"><dt>Malware Families</dt><dd>{data.kpis.total_malware_families}</dd></div>
                <div className="meta-item"><dt>Campaigns</dt><dd>{data.kpis.total_campaigns}</dd></div>
                <div className="meta-item"><dt>Vulnerabilities</dt><dd>{data.kpis.total_vulnerabilities}</dd></div>
                <div className="meta-item"><dt>KEV CVEs</dt><dd>{data.kpis.kev_vulnerabilities}</dd></div>
                <div className="meta-item"><dt>Reports</dt><dd>{data.kpis.total_reports}</dd></div>
                <div className="meta-item"><dt>Approved Reports</dt><dd>{data.kpis.approved_reports}</dd></div>
                <div className="meta-item"><dt>Hunt Cases</dt><dd>{data.kpis.total_hunt_cases}</dd></div>
                <div className="meta-item"><dt>ATT&amp;CK Mapped</dt><dd>{data.kpis.mapped_mitre_techniques}</dd></div>
                <div className="meta-item"><dt>AI Drafts Pending</dt><dd>{data.kpis.ai_drafts_pending_review}</dd></div>
                <div className="meta-item"><dt>STIX/TAXII Runs</dt><dd>{data.kpis.stix_exchange_runs_total}</dd></div>
              </div>

              <div className="sub-card">
                <div className="sub-card-header">
                  <h3 className="sub-card-title">Top Recommended Topics</h3>
                  <a href="#/recommendations" className="action-btn action-btn-secondary action-btn-compact">
                    View All
                  </a>
                </div>
                {topRecs.length === 0 ? (
                  <p className="muted-line">
                    No active topic recommendations yet. Open Topic Recommender to generate leads.
                  </p>
                ) : (
                  <ul className="revision-list">
                    {topRecs.map((rec) => (
                      <li key={rec.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">{rec.category}</span>
                          <span className="tiny-pill tiny-pill-muted">
                            Score {rec.relevance_score} · Conf {rec.confidence}%
                          </span>
                        </div>
                        <div className="revision-desc">{rec.title}</div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </details>

          {/* Compact Single-Row Global Search + Optional Threat Heatmap Toggle */}
          <div className="sub-card" aria-label="Global search and threat heatmap">
            <div className="status-header" style={{ alignItems: "center", gap: "0.75rem" }}>
              <form
                className="hero-search-form"
                style={{ flex: 1 }}
                onSubmit={(e) => void handleHeroSearch(e)}
              >
                <input
                  type="text"
                  className="filter-input hero-search-input"
                  aria-label="Hero global search"
                  placeholder="Search any IP, Domain, Hash, CVE, Threat Actor, or Advisory..."
                  value={heroQuery}
                  onChange={(e) => setHeroQuery(e.target.value)}
                />
                <button
                  type="submit"
                  className="action-btn action-btn-compact"
                  disabled={heroBusy || !heroQuery.trim()}
                >
                  {heroBusy ? "Searching..." : "Search"}
                </button>
                {heroResults !== null && (
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => {
                      setHeroResults(null);
                      setHeroQuery("");
                    }}
                  >
                    Clear
                  </button>
                )}
              </form>
              <div className="tab-list" role="tablist" aria-label="Dashboard view mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected={dashTab === "overview"}
                  className={`tab-btn ${dashTab === "overview" ? "tab-btn-active" : ""}`}
                  onClick={() => setDashTab("overview")}
                >
                  Overview
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={dashTab === "heatmap"}
                  className={`tab-btn ${dashTab === "heatmap" ? "tab-btn-active" : ""}`}
                  onClick={() => setDashTab("heatmap")}
                >
                  Threat Heatmap
                </button>
              </div>
            </div>

            {heroError && (
              <div className="error-box" role="alert">
                {heroError}
              </div>
            )}

            {heroResults !== null && (
              <div className="hero-search-results">
                {heroResults.length === 0 ? (
                  <p className="muted-line">No matching intelligence items found.</p>
                ) : (
                  <ul className="revision-list">
                    {heroResults.map((item) => (
                      <li key={`${item.entity_type}-${item.id}`} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill tiny-pill-muted">{item.entity_type.toUpperCase()}</span>
                          <span className="tiny-pill">{item.severity.toUpperCase()}</span>
                          <strong>{item.title}</strong>
                        </div>
                        <div className="action-row">
                          <QuickJump label="Inspect" route={item.route.replace(/^#\/?/, "")} onNavigate={onNavigate} />
                          <QuickJump label="Open in Hunting Room" route="hunting-room" onNavigate={onNavigate} />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>

          {dashTab === "heatmap" && (
            <ThreatWorldMap threats={mapThreats} onNavigate={onNavigate} />
          )}

          {(() => {
            const crit = Math.max(0, data.kpis.critical_high_certin_advisories);
            const highIoc = Math.max(0, data.kpis.high_critical_iocs);
            const pending = Math.max(0, data.kpis.pending_processing_items);
            const processed = Math.max(0, data.kpis.processed_intel_items);
            const hasDist = crit + highIoc + pending + processed > 0;
            const hasQueue = priorityQueue.length > 0;
            if (!hasDist && !hasQueue) return null;
            const total = Math.max(1, crit + highIoc + pending + processed);
            return (
              <div className="dashboard-action-grid">
                {hasDist && (
                  <div className="sub-card" aria-label="Severity distribution bar">
                    <h3 className="sub-card-title">Distribution</h3>
                    <div className="stacked-bar" role="img" aria-label="Horizontal stacked severity distribution">
                      {crit > 0 && <span style={{ width: `${(crit / total) * 100}%`, background: "#dc2626" }} title={`Critical Advisories: ${crit}`} />}
                      {highIoc > 0 && <span style={{ width: `${(highIoc / total) * 100}%`, background: "#ea580c" }} title={`High IOCs: ${highIoc}`} />}
                      {pending > 0 && <span style={{ width: `${(pending / total) * 100}%`, background: "#d97706" }} title={`Pending Triage: ${pending}`} />}
                      {processed > 0 && <span style={{ width: `${(processed / total) * 100}%`, background: "#0f766e" }} title={`Processed: ${processed}`} />}
                    </div>
                    <div className="flag-row">
                      {crit > 0 && <span className="tiny-pill">Critical Advisories: {crit}</span>}
                      {highIoc > 0 && <span className="tiny-pill">High IOCs: {highIoc}</span>}
                      {pending > 0 && <span className="tiny-pill">Pending Triage: {pending}</span>}
                      {processed > 0 && <span className="tiny-pill">Processed: {processed}</span>}
                    </div>
                  </div>
                )}
                {hasQueue && (
                  <div className="sub-card" aria-label="Today's Priority Queue">
                    <div className="sub-card-header">
                      <h3 className="sub-card-title">Today&rsquo;s Priority Queue</h3>
                      <QuickJump label="View All" route="certin" onNavigate={onNavigate} />
                    </div>
                    <ul className="revision-list">
                      {priorityQueue.slice(0, 4).map((item) => (
                        <li key={`${item.entity_type}-${item.id}`} className="revision-item">
                          <div className="revision-top">
                            <span className="tiny-pill">{item.severity.toUpperCase()}</span>
                            <strong>{item.title}</strong>
                          </div>
                          <div className="flag-row" aria-label="Normalized intelligence metadata">
                            <span className="tiny-pill">
                              Tier: {item.region === "India" ? "T1" : "T2"}
                            </span>
                            <span className="tiny-pill">
                              Region: {item.region || "Global"}
                            </span>
                            <span className="tiny-pill">Confidence: Medium</span>
                            <span className="tiny-pill">Reliability: B</span>
                            <span className="tiny-pill">Sources: 1</span>
                          </div>
                          <div className="action-row">
                            <QuickJump label="Investigate" route={item.route.replace(/^#\/?/, "")} onNavigate={onNavigate} />
                            <QuickJump label="Open in Hunting Room" route="hunting-room" onNavigate={onNavigate} />
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            );
          })()}
        </>
      )}

      {currentUser && data && (
        <div
          style={{
            display: "grid",
            gap: "var(--tnx-space-4, 1rem)",
            marginTop: "var(--tnx-space-4, 1rem)",
          }}
        >
          <IntelFilterBar value={intelFilter} onChange={setIntelFilter} />
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
              gap: "var(--tnx-space-4, 1rem)",
            }}
          >
            <TodayBriefCard
              delta24h={data.kpis.total_intel_items}
              indiaHighAlerts={data.kpis.total_certin_advisories}
              watchlistHits={priorityQueue.length}
              chips={priorityQueue.slice(0, 3).map((item) => ({
                kind: item.entity_type === "ioc" ? "ioc" : "advisory",
                label: item.title,
              }))}
            />
            <SwitchableChartCard baseTotal={Math.max(1, data.kpis.total_intel_items)} />
          </div>
          <DashboardSectionsGrid />
        </div>
      )}

      {/* On-Demand Slide-Over Drawer: Audit Events & System Schema Status */}
      {drawer && data && (
        <div
          className="slide-drawer-backdrop"
          onClick={() => setDrawer(null)}
          role="presentation"
        >
          <aside
            className="slide-drawer-panel bento-drawer"
            role="dialog"
            aria-modal="true"
            aria-label={
              drawer === "audit"
                ? "Recent Audit Events"
                : drawer === "health"
                  ? "Feed Health Details"
                  : "System Schema Status"
            }
            onClick={(e) => e.stopPropagation()}
          >
            <div className="status-header">
              <h3 className="sub-card-title">
                {drawer === "audit"
                  ? "Recent Audit Events"
                  : drawer === "health"
                    ? "Feed Health & Sync"
                    : "System & Schema Status"}
              </h3>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setDrawer(null)}
                aria-label="Close drawer"
              >
                <IconClose size={14} />
                Close
              </button>
            </div>

            {drawer === "health" && (
              <div className="auth-form">
                <dl className="compact-dl">
                  <div>
                    <dt>Enabled Sources</dt>
                    <dd>{data.kpis.enabled_sources}</dd>
                  </div>
                  <div>
                    <dt>Failing Sources</dt>
                    <dd>{data.kpis.failing_sources}</dd>
                  </div>
                  <div>
                    <dt>Stale Sources</dt>
                    <dd>{data.kpis.stale_sources}</dd>
                  </div>
                  <div>
                    <dt>Last Sync</dt>
                    <dd>
                      {data.generated_at_utc
                        ? new Date(data.generated_at_utc).toLocaleTimeString()
                        : "Ready"}
                    </dd>
                  </div>
                </dl>
                {syncNotice && <p className="muted-line">{syncNotice}</p>}
                <div className="action-row">
                  <button
                    type="button"
                    className="action-btn action-btn-compact"
                    onClick={() => void handleSyncAll()}
                  >
                    Sync All
                  </button>
                  <QuickJump label="Manage Sources" route="sources" onNavigate={onNavigate} />
                </div>
              </div>
            )}

            {drawer === "schema" && (
              <dl className="compact-dl">
                <div>
                  <dt>Database</dt>
                  <dd>{data.system.database_status}</dd>
                </div>
                <div>
                  <dt>Latency</dt>
                  <dd>
                    {typeof data.system.database_latency_ms === "number"
                      ? `${data.system.database_latency_ms} ms`
                      : "—"}
                  </dd>
                </div>
                <div>
                  <dt>Schema Head</dt>
                  <dd>{data.system.schema_head ?? "—"}</dd>
                </div>
                <div>
                  <dt>Migrations</dt>
                  <dd>{data.system.total_migrations}</dd>
                </div>
                <div>
                  <dt>Version</dt>
                  <dd>{data.system.version}</dd>
                </div>
              </dl>
            )}

            {drawer === "audit" &&
              (data.audit_restricted ? (
                <p className="muted-line">
                  Admin role required to inspect organization audit events.
                </p>
              ) : data.recent_audit_events.length === 0 ? (
                <p className="muted-line">No audit events recorded yet.</p>
              ) : (
                <ul className="revision-list">
                  {data.recent_audit_events.map((ev) => (
                    <li key={ev.id} className="revision-item">
                      <div className="revision-top">
                        <span className="tiny-pill">{ev.action}</span>
                        <span className="revision-meta">{ev.created_at}</span>
                      </div>
                      <span className="revision-meta">
                        Target: {ev.target_type}
                        {ev.target_id ? `:${ev.target_id}` : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              ))}
          </aside>
        </div>
      )}
      </>
      )}
    </section>
  );
}
