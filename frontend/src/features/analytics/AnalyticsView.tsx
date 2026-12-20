import { useCallback, useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";

interface DailyPoint {
  date: string;
  intel_items: number;
  iocs: number;
  advisories: number;
}

interface AnalyticsOverview {
  window_days: number;
  generated_at_utc: string;
  daily_intake_trend: DailyPoint[];
  ioc_by_type_and_severity: Record<string, Record<string, number>>;
  source_reliability_distribution: Record<string, number>;
  top_mitre_techniques: Array<{ technique_id: string; count: number }>;
  report_workflow_breakdown: Record<string, number>;
  hunt_case_status_breakdown: Record<string, number>;
  ai_review_breakdown: Record<string, number>;
}

export function AnalyticsView() {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const [windowDays, setWindowDays] = useState<7 | 30 | 90>(30);
  const [data, setData] = useState<AnalyticsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/analytics/overview?window_days=${windowDays}`, {
        credentials: "include",
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Failed to load analytics (HTTP ${res.status}).`);
      }
      setData((await res.json()) as AnalyticsOverview);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analytics.");
    } finally {
      setLoading(false);
    }
  }, [apiBase, windowDays]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const maxTrend = useMemo(() => {
    if (!data || data.daily_intake_trend.length === 0) return 1;
    return Math.max(
      1,
      ...data.daily_intake_trend.map((d) => d.intel_items + d.iocs + d.advisories)
    );
  }, [data]);

  const maxReliability = useMemo(() => {
    if (!data) return 1;
    return Math.max(1, ...Object.values(data.source_reliability_distribution));
  }, [data]);

  const csvUrl = `${apiBase}/api/v1/analytics/export.csv?window_days=${windowDays}`;

  return (
    <section className="panel" aria-label="Advanced Analytics">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Advanced Analytics (M42)</h2>
          <p className="panel-subtitle">
            Real organization-scoped aggregations across intake, reliability, ATT&amp;CK, reports,
            hunts, and AI drafts.
          </p>
        </div>
        <div className="action-row">
          {([7, 30, 90] as const).map((w) => (
            <button
              key={w}
              type="button"
              className={`action-btn action-btn-compact ${windowDays === w ? "" : "action-btn-secondary"}`}
              onClick={() => setWindowDays(w)}
            >
              {w}d
            </button>
          ))}
          <a
            href={csvUrl}
            className="action-btn action-btn-secondary action-btn-compact"
            download={`threatnex-analytics-${windowDays}d.csv`}
          >
            Export CSV
          </a>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadOverview()} />}
      {loading || !data ? (
        <LoadingSkeleton label="Loading analytics aggregations..." />
      ) : (
        <>
          <div className="sub-card">
            <h3 className="sub-card-title">Daily Intake Trend ({data.window_days}d)</h3>
            {data.daily_intake_trend.length === 0 ? (
              <EmptyState
                title="No intake records in this window"
                description="Collect feeds, advisories, or IOCs to populate real trend bars."
              />
            ) : (
              <svg
                viewBox="0 0 640 180"
                width="100%"
                role="img"
                aria-label="Daily intelligence intake trend bar chart"
              >
                {data.daily_intake_trend.map((pt, idx) => {
                  const total = pt.intel_items + pt.iocs + pt.advisories;
                  const barW = Math.max(8, Math.floor(560 / data.daily_intake_trend.length) - 4);
                  const x = 40 + idx * (barW + 4);
                  const h = Math.round((total / maxTrend) * 120);
                  return (
                    <g key={pt.date}>
                      <rect x={x} y={140 - h} width={barW} height={h} fill="#38bdf8" rx="2" />
                      <title>{`${pt.date}: intel=${pt.intel_items}, iocs=${pt.iocs}, advisories=${pt.advisories}`}</title>
                    </g>
                  );
                })}
              </svg>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Source Reliability Distribution (Admiralty A–F)</h3>
            <svg
              viewBox="0 0 480 140"
              width="100%"
              role="img"
              aria-label="Source reliability distribution chart"
            >
              {("ABCDEF".split("") as string[]).map((tier, idx) => {
                const count = data.source_reliability_distribution[tier] ?? 0;
                const h = Math.round((count / maxReliability) * 85);
                const x = 40 + idx * 70;
                return (
                  <g key={tier}>
                    <rect x={x} y={105 - h} width="40" height={h} fill="#14b8a6" rx="3" />
                    <text x={x + 20} y={125} textAnchor="middle" fontSize="12" fill="currentColor">
                      {tier} ({count})
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="summary-split">
            <div className="sub-card">
              <h3 className="sub-card-title">Top ATT&amp;CK Techniques</h3>
              {data.top_mitre_techniques.length === 0 ? (
                <p className="muted-line">No ATT&amp;CK mappings recorded yet.</p>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Technique</th>
                      <th>Mappings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_mitre_techniques.map((t) => (
                      <tr key={t.technique_id}>
                        <td>{t.technique_id}</td>
                        <td>{t.count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div className="sub-card">
              <h3 className="sub-card-title">Workflow Breakdowns</h3>
              <p className="revision-meta">
                Reports:{" "}
                {Object.entries(data.report_workflow_breakdown)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(", ") || "none"}
              </p>
              <p className="revision-meta">
                Hunts:{" "}
                {Object.entries(data.hunt_case_status_breakdown)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(", ") || "none"}
              </p>
              <p className="revision-meta">
                AI Reviews:{" "}
                {Object.entries(data.ai_review_breakdown)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(", ") || "none"}
              </p>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
