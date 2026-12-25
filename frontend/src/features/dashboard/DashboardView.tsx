import { useCallback, useEffect, useRef, useState } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import { DashboardHeroCharts } from "./DashboardHeroCharts";
import type { AuthUser } from "../auth/types";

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

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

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

  return (
    <section className="status-card" aria-labelledby="dashboard-heading">
      <div className="status-header">
        <div>
          <h2 id="dashboard-heading" className="panel-title">
            Analyst Dashboard (M06)
          </h2>
          <p className="panel-subtitle">
            Live organization-scoped KPIs, recent security activity, and database/schema health.
            Zero simulated demo data.
          </p>
        </div>
        {currentUser && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadSummary()}
            disabled={loading}
          >
            {loading ? "Loading..." : "Refresh Dashboard"}
          </button>
        )}
      </div>

      {!currentUser && (
        <EmptyState
          title="Sign in required"
          description="Sign in to view organization KPIs and recent activity."
        />
      )}

      {errorMessage && (
        <ErrorBanner
          title="Dashboard Error"
          message={errorMessage}
          onRetry={() => void loadSummary()}
        />
      )}

      {loading && !data && <LoadingSkeleton rows={4} label="Loading dashboard metrics..." />}

      {data && (
        <>
          <DashboardHeroCharts kpis={data.kpis} onNavigate={onNavigate} />
          <div
            aria-label="SOC Pipeline Telemetry"
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
              gap: "0.75rem",
              marginBottom: "1rem",
            }}
          >
            {[
              { label: "Active Sources", value: data.kpis.enabled_sources, color: "#38bdf8" },
              { label: "Ingested Intel", value: data.kpis.total_intel_items, color: "#14b8a6" },
              { label: "High/Crit IOCs", value: data.kpis.high_critical_iocs, color: "#f97316" },
              { label: "Live Hunts", value: data.kpis.active_hunt_cases, color: "#a78bfa" },
            ].map((tile) => (
              <div
                key={tile.label}
                style={{
                  background: "var(--bg-surface)",
                  backdropFilter: "var(--glass-blur)",
                  border: "1px solid var(--border-subtle)",
                  borderTop: `2px solid ${tile.color}`,
                  borderRadius: "var(--radius-md)",
                  padding: "0.7rem 0.9rem",
                }}
              >
                <div
                  style={{
                    fontSize: "11px",
                    textTransform: "uppercase",
                    letterSpacing: "0.05em",
                    color: "var(--text-muted)",
                  }}
                >
                  {tile.label}
                </div>
                <div
                  style={{
                    fontSize: "1.45rem",
                    fontWeight: 700,
                    fontFamily: "var(--font-mono)",
                    fontVariantNumeric: "tabular-nums",
                    color: "var(--text-primary)",
                    marginTop: "2px",
                  }}
                >
                  {tile.value}
                </div>
              </div>
            ))}
          </div>

          <div className="kpi-band">
            <div className="kpi-band-header">
              <h3 className="kpi-band-title">Collection &amp; Freshness</h3>
              <div className="action-row">
                <QuickJump label="Sources" route="sources" onNavigate={onNavigate} />
                <QuickJump label="Feeds" route="feeds" onNavigate={onNavigate} />
                <QuickJump label="CERT-In" route="certin" onNavigate={onNavigate} />
                <QuickJump label="Global Feed" route="global-feed" onNavigate={onNavigate} />
              </div>
            </div>
            <div className="meta-grid">
              <div className="meta-item">
                <dt>Total Sources</dt>
                <dd>{data.kpis.total_sources}</dd>
              </div>
              <div className="meta-item">
                <dt>Enabled Sources</dt>
                <dd>{data.kpis.enabled_sources}</dd>
              </div>
              <div className="meta-item">
                <dt>Failing Sources</dt>
                <dd>{data.kpis.failing_sources}</dd>
              </div>
              <div className="meta-item">
                <dt>Stale Sources</dt>
                <dd>{data.kpis.stale_sources}</dd>
              </div>
              <div className="meta-item">
                <dt>Intel Items</dt>
                <dd>{data.kpis.total_intel_items}</dd>
              </div>
              <div className="meta-item">
                <dt>Global Feed Items</dt>
                <dd>{data.kpis.global_feed_items}</dd>
              </div>
              <div className="meta-item">
                <dt>CERT-In Advisories</dt>
                <dd>{data.kpis.total_certin_advisories}</dd>
              </div>
              <div className="meta-item">
                <dt>CERT-In Crit/High</dt>
                <dd>{data.kpis.critical_high_certin_advisories}</dd>
              </div>
              <div className="meta-item">
                <dt>Processed Items</dt>
                <dd>{data.kpis.processed_intel_items}</dd>
              </div>
              <div className="meta-item">
                <dt>Pending Processing</dt>
                <dd>{data.kpis.pending_processing_items}</dd>
              </div>
              <div className="meta-item">
                <dt>Correlations</dt>
                <dd>{data.kpis.total_correlations}</dd>
              </div>
              <div className="meta-item">
                <dt>Duplicate Links</dt>
                <dd>{data.kpis.duplicate_links}</dd>
              </div>
              <div className="meta-item">
                <dt>Bookmarks</dt>
                <dd>{data.kpis.total_bookmarks}</dd>
              </div>
              <div className="meta-item">
                <dt>Archived Bookmarks</dt>
                <dd>{data.kpis.archived_bookmarks}</dd>
              </div>
            </div>
          </div>

          <div className="kpi-band">
            <div className="kpi-band-header">
              <h3 className="kpi-band-title">IOC &amp; Risk Pipeline</h3>
              <div className="action-row">
                <QuickJump label="IOC Manager" route="iocs" onNavigate={onNavigate} />
                <QuickJump label="Enrichment" route="enrichment" onNavigate={onNavigate} />
                <QuickJump
                  label="Risk Assessment"
                  route="risk-assessment"
                  onNavigate={onNavigate}
                />
              </div>
            </div>
            <div className="meta-grid">
              <div className="meta-item">
                <dt>Total IOCs</dt>
                <dd>{data.kpis.total_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>High/Critical IOCs</dt>
                <dd>{data.kpis.high_critical_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>Import Batches</dt>
                <dd>{data.kpis.total_import_batches}</dd>
              </div>
              <div className="meta-item">
                <dt>Warning IOCs</dt>
                <dd>{data.kpis.warning_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>Non-Routable IOCs</dt>
                <dd>{data.kpis.non_routable_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>Enriched IOCs</dt>
                <dd>{data.kpis.enriched_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>Enrichment Failures</dt>
                <dd>{data.kpis.enrichment_failures}</dd>
              </div>
              <div className="meta-item">
                <dt>High-Risk IOCs</dt>
                <dd>{data.kpis.high_risk_iocs}</dd>
              </div>
              <div className="meta-item">
                <dt>Unknown-Risk IOCs</dt>
                <dd>{data.kpis.unknown_risk_iocs}</dd>
              </div>
            </div>
          </div>

          <div className="kpi-band">
            <div className="kpi-band-header">
              <h3 className="kpi-band-title">Threat Entities &amp; CVEs</h3>
              <div className="action-row">
                <QuickJump label="Threat Actors" route="threat-actors" onNavigate={onNavigate} />
                <QuickJump label="Malware" route="malware" onNavigate={onNavigate} />
                <QuickJump label="Campaigns" route="campaigns" onNavigate={onNavigate} />
                <QuickJump label="CVEs" route="vulnerabilities" onNavigate={onNavigate} />
              </div>
            </div>
            <div className="meta-grid">
              <div className="meta-item">
                <dt>Threat Actors</dt>
                <dd>{data.kpis.total_threat_actors}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Threat Actors</dt>
                <dd>{data.kpis.active_threat_actors}</dd>
              </div>
              <div className="meta-item">
                <dt>Malware Families</dt>
                <dd>{data.kpis.total_malware_families}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Malware</dt>
                <dd>{data.kpis.active_malware_families}</dd>
              </div>
              <div className="meta-item">
                <dt>Campaigns</dt>
                <dd>{data.kpis.total_campaigns}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Campaigns</dt>
                <dd>{data.kpis.active_campaigns}</dd>
              </div>
              <div className="meta-item">
                <dt>Vulnerabilities</dt>
                <dd>{data.kpis.total_vulnerabilities}</dd>
              </div>
              <div className="meta-item">
                <dt>KEV CVEs</dt>
                <dd>{data.kpis.kev_vulnerabilities}</dd>
              </div>
            </div>
          </div>

          <div className="kpi-band">
            <div className="kpi-band-header">
              <h3 className="kpi-band-title">Workspace &amp; Organization</h3>
              <div className="action-row">
                <QuickJump label="Workspace" route="workspace" onNavigate={onNavigate} />
                <QuickJump label="Reports" route="reports" onNavigate={onNavigate} />
                <QuickJump label="Hunting Room" route="hunting-room" onNavigate={onNavigate} />
                <QuickJump label="Audit Log" route="audit" onNavigate={onNavigate} />
              </div>
            </div>
            <div className="meta-grid">
              <div className="meta-item">
                <dt>Total Users</dt>
                <dd>{data.kpis.total_users}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Users</dt>
                <dd>{data.kpis.active_users}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Sessions</dt>
                <dd>{data.kpis.active_sessions}</dd>
              </div>
              <div className="meta-item">
                <dt>Audit Events (7d)</dt>
                <dd>{data.audit_restricted ? "Restricted" : data.kpis.audit_events_last_7d}</dd>
              </div>
              <div className="meta-item">
                <dt>Open Tasks</dt>
                <dd>{data.kpis.open_tasks}</dd>
              </div>
              <div className="meta-item">
                <dt>High-Priority Tasks</dt>
                <dd>{data.kpis.high_priority_tasks}</dd>
              </div>
              <div className="meta-item">
                <dt>Analyst Notes</dt>
                <dd>{data.kpis.total_notes}</dd>
              </div>
              <div className="meta-item">
                <dt>Reports</dt>
                <dd>{data.kpis.total_reports}</dd>
              </div>
              <div className="meta-item">
                <dt>Approved Reports</dt>
                <dd>{data.kpis.approved_reports}</dd>
              </div>
              <div className="meta-item">
                <dt>Hunt Cases</dt>
                <dd>{data.kpis.total_hunt_cases}</dd>
              </div>
              <div className="meta-item">
                <dt>Active Hunts</dt>
                <dd>{data.kpis.active_hunt_cases}</dd>
              </div>
              <div className="meta-item">
                <dt>Open Topics</dt>
                <dd>{data.kpis.open_recommendations}</dd>
              </div>
              <div className="meta-item">
                <dt>Converted Topics</dt>
                <dd>{data.kpis.converted_recommendations}</dd>
              </div>
              <div className="meta-item">
                <dt>Enabled Providers</dt>
                <dd>{data.kpis.enabled_providers}</dd>
              </div>
              <div className="meta-item">
                <dt>Degraded Providers</dt>
                <dd>{data.kpis.degraded_providers}</dd>
              </div>
              <div className="meta-item">
                <dt>ATT&amp;CK Mapped</dt>
                <dd>{data.kpis.mapped_mitre_techniques}</dd>
              </div>
              <div className="meta-item">
                <dt>Entity Correlations</dt>
                <dd>{data.kpis.total_entity_correlations}</dd>
              </div>
              <div className="meta-item">
                <dt>Confirmed Correlations</dt>
                <dd>{data.kpis.confirmed_entity_correlations}</dd>
              </div>
              <div className="meta-item">
                <dt>AI Drafts Pending</dt>
                <dd>{data.kpis.ai_drafts_pending_review}</dd>
              </div>
              <div className="meta-item">
                <dt>Local AI Status</dt>
                <dd>
                  <span className="tiny-pill tiny-pill-muted">{data.kpis.local_ai_status}</span>
                </dd>
              </div>
              <div className="meta-item">
                <dt>STIX/TAXII Runs</dt>
                <dd>{data.kpis.stix_exchange_runs_total}</dd>
              </div>
              <div className="meta-item">
                <dt>Unread Alerts</dt>
                <dd>{data.kpis.unread_notifications}</dd>
              </div>
              <div className="meta-item">
                <dt>Detection Rules</dt>
                <dd>{data.kpis.total_detection_rules}</dd>
              </div>
            </div>
          </div>

          <div className="sub-card">
            <div className="sub-card-header">
              <h3 className="sub-card-title">Top Recommended Topics</h3>
              <a
                href="#/recommendations"
                className="action-btn action-btn-secondary action-btn-compact"
              >
                View All
              </a>
            </div>
            {topRecs.length === 0 ? (
              <p className="muted-line">
                No active topic recommendations yet. Open Topic Recommender to generate leads from
                local intelligence.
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

          <div className="summary-split">
            <div className="sub-card">
              <h3 className="sub-card-title">System &amp; Schema Status</h3>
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
              </dl>
            </div>

            <div className="sub-card">
              <h3 className="sub-card-title">Recent Audit Events</h3>
              {data.audit_restricted ? (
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
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
