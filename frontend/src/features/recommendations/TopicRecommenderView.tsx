import { useCallback, useEffect, useRef, useState } from "react";
import { EpistemicBadge } from "../../components/ui/Badge";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface TriggerEntity {
  entity_type: string;
  entity_id: string | null;
  label: string;
  source_name: string;
  reference_url: string | null;
  observed_at: string | null;
  defanged_value: string | null;
}

interface DecisionRecord {
  decision: string;
  note: string | null;
  user_id: string | null;
  linked_hunt_case_id: string | null;
  linked_report_id: string | null;
  linked_bookmark_id: string | null;
  decided_at: string;
}

export interface TopicRecommendationItem {
  id: string;
  dedup_key: string;
  category: string;
  title: string;
  why_suggested: string;
  relevance_score: number;
  severity: string;
  source_reliability: string | null;
  confidence: number;
  epistemic_label: string;
  data_freshness: string;
  date_range_start: string | null;
  date_range_end: string | null;
  sectors: string[];
  regions: string[];
  trigger_entities: TriggerEntity[];
  suggested_questions: string[];
  recommended_pivots: string[];
  recommended_template_key: string;
  limitations: string | null;
  signal_breakdown: Record<string, number>;
  engine_version: string;
  generated_at: string;
  decision: DecisionRecord | null;
}

interface RecommendationFacets {
  total_active: number;
  total_accepted: number;
  total_dismissed: number;
  total_bookmarked: number;
  total_converted_to_hunt: number;
  total_converted_to_report: number;
}

interface TopicRecommenderViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const CATEGORIES: Array<{ value: string; label: string }> = [
  { value: "", label: "All 12 categories" },
  { value: "threat_actor_apt", label: "Threat Actor / APT" },
  { value: "malware_rat_loader", label: "Malware / RAT / Loader" },
  { value: "ransomware_extortion", label: "Ransomware & Extortion" },
  { value: "phishing_fraud_bec", label: "Phishing / Fraud / BEC" },
  { value: "vulnerability_exploitation", label: "Vulnerability & Exploitation" },
  { value: "ioc_infrastructure", label: "IOC & Infrastructure" },
  { value: "campaign_intelligence", label: "Campaign Intelligence" },
  { value: "sector_geography", label: "Sector / Geography" },
  { value: "cloud_identity", label: "Cloud & Identity" },
  { value: "threat_hunting_detection", label: "Threat Hunting & Detection" },
  { value: "certin_gov_advisory", label: "CERT-In & Gov Advisory" },
  { value: "strategic_executive_brief", label: "Strategic / Executive Brief" },
];

function formatEnumLabel(raw: string): string {
  return raw
    .replaceAll("_", " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function safeExternalUrl(raw: string | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function parseSearchFromHash(): string {
  const hash = globalThis.location.hash || "";
  const idx = hash.indexOf("?");
  if (idx === -1) return "";
  return new URLSearchParams(hash.slice(idx + 1)).get("q") || "";
}

export function TopicRecommenderView({ currentUser, csrfToken }: TopicRecommenderViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<TopicRecommendationItem[]>([]);
  const [facets, setFacets] = useState<RecommendationFacets>({
    total_active: 0,
    total_accepted: 0,
    total_dismissed: 0,
    total_bookmarked: 0,
    total_converted_to_hunt: 0,
    total_converted_to_report: 0,
  });
  const [preferredSectors, setPreferredSectors] = useState<string[]>([]);
  const [preferredRegions, setPreferredRegions] = useState<string[]>([]);

  // Filters
  const [windowDays, setWindowDays] = useState("30");
  const [category, setCategory] = useState("");
  const [sector, setSector] = useState("");
  const [region, setRegion] = useState("");
  const [severity, setSeverity] = useState("");
  const [reliability, setReliability] = useState("");
  const [minConfidence, setMinConfidence] = useState("");
  const [freshness, setFreshness] = useState("");
  const [decisionState, setDecisionState] = useState("all");
  const [search, setSearch] = useState(() => parseSearchFromHash());

  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadRecommendations = useCallback(async () => {
    if (!currentUser) return;
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    const params = new URLSearchParams();
    if (category) params.set("category", category);
    if (sector.trim()) params.set("sector", sector.trim());
    if (region.trim()) params.set("region", region.trim());
    if (severity) params.set("severity", severity);
    if (reliability) params.set("source_reliability", reliability);
    if (minConfidence) params.set("min_confidence", minConfidence);
    if (freshness) params.set("data_freshness", freshness);
    if (decisionState) params.set("decision_state", decisionState);
    if (search.trim()) params.set("search", search.trim());
    const qs = params.toString() ? `?${params.toString()}` : "";
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/recommendations${qs}`, {
        credentials: "include",
      });
      if (!resp.ok) throw new Error(`Failed to load recommendations (HTTP ${resp.status}).`);
      const data = (await resp.json()) as {
        items: TopicRecommendationItem[];
        facets: RecommendationFacets;
      };
      if (!isMountedRef.current) return;
      setItems(data.items);
      setFacets(data.facets);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to load recommendations.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [
    currentUser,
    category,
    sector,
    region,
    severity,
    reliability,
    minConfidence,
    freshness,
    decisionState,
    search,
  ]);

  const loadInterests = useCallback(async () => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/settings/me`, {
        credentials: "include",
      });
      if (!resp.ok) return;
      const data = (await resp.json()) as {
        preferred_sectors?: string[];
        preferred_regions?: string[];
      };
      if (!isMountedRef.current) return;
      setPreferredSectors(data.preferred_sectors ?? []);
      setPreferredRegions(data.preferred_regions ?? []);
    } catch {
      // Non-blocking interest display
    }
  }, [currentUser]);

  useEffect(() => {
    void loadRecommendations();
  }, [loadRecommendations]);

  useEffect(() => {
    void loadInterests();
  }, [loadInterests]);

  const handleGenerate = async () => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/recommendations/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({ window_days: Number(windowDays) }),
      });
      const body = (await resp.json().catch(() => null)) as {
        total_emitted?: number;
        created_count?: number;
        updated_count?: number;
        detail?: string;
      } | null;
      if (!resp.ok) throw new Error(body?.detail || `Generate failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(
        `Generated ${body?.total_emitted ?? 0} recommendation(s) (${body?.created_count ?? 0} new, ${body?.updated_count ?? 0} refreshed).`
      );
      await loadRecommendations();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Generate failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDecision = async (recId: string, decision: "accepted" | "dismissed" | "bookmarked") => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/recommendations/${recId}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({ decision }),
      });
      if (!resp.ok) throw new Error(`Decision failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(`Marked recommendation as ${decision}.`);
      await loadRecommendations();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Decision failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleConvertToHunt = async (recId: string) => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/recommendations/${recId}/convert-to-hunt`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({}),
      });
      const body = (await resp.json().catch(() => null)) as {
        case_code?: string;
        detail?: string;
      } | null;
      if (!resp.ok) throw new Error(body?.detail || `Convert to hunt failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(`Created hunt case ${body?.case_code ?? ""}. Opening Hunting Room.`);
      globalThis.location.hash = "#/hunting-room";
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Convert to hunt failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleConvertToReport = async (recId: string) => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/recommendations/${recId}/convert-to-report`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({}),
      });
      const body = (await resp.json().catch(() => null)) as {
        report_number?: string;
        detail?: string;
      } | null;
      if (!resp.ok) throw new Error(body?.detail || `Convert to report failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(`Created report draft ${body?.report_number ?? ""}. Opening Report Studio.`);
      globalThis.location.hash = "#/reports";
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Convert to report failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="recs-heading">
      <div className="status-header">
        <div>
          <h2 id="recs-heading" className="panel-title">
            Intelligence Topic Recommender (P4)
          </h2>
          <p className="panel-subtitle">
            Deterministic offline rule engine ranking grounded intelligence leads across 12
            categories (confidence capped &lt;= 90%, zero external AI, zero fabricated topics).
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            <select
              className="filter-input"
              aria-label="Recommendation window"
              value={windowDays}
              onChange={(e) => setWindowDays(e.target.value)}
            >
              <option value="7">7d window</option>
              <option value="30">30d window</option>
              <option value="90">90d window</option>
              <option value="365">365d window</option>
            </select>
            {canManage && (
              <button
                type="button"
                className="action-btn action-btn-compact"
                disabled={busy}
                onClick={() => void handleGenerate()}
              >
                {busy ? "Working..." : "Generate Recommendations"}
              </button>
            )}
          </div>
        )}
      </div>

      {!currentUser && (
        <EmptyState
          title="Sign in required"
          description="Sign in to view or generate organization topic recommendations."
        />
      )}
      {errorMessage && <ErrorBanner message={errorMessage} onRetry={() => void loadRecommendations()} />}
      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="flag-row">
            <span className="revision-meta">Active Interests:</span>
            {preferredSectors.length === 0 && preferredRegions.length === 0 ? (
              <span className="tiny-pill tiny-pill-muted">Default (no custom filters)</span>
            ) : (
              <>
                {preferredSectors.map((s) => (
                  <span key={`sec-${s}`} className="tiny-pill">
                    sector: {s}
                  </span>
                ))}
                {preferredRegions.map((r) => (
                  <span key={`reg-${r}`} className="tiny-pill">
                    region: {r}
                  </span>
                ))}
              </>
            )}
            <a href="#/settings" className="revision-meta">
              Configure in Settings
            </a>
          </div>

          <div className="meta-grid">
            <div className="meta-item"><dt>Active Topics</dt><dd>{facets.total_active}</dd></div>
            <div className="meta-item"><dt>Accepted</dt><dd>{facets.total_accepted}</dd></div>
            <div className="meta-item"><dt>Converted to Hunt</dt><dd>{facets.total_converted_to_hunt}</dd></div>
            <div className="meta-item"><dt>Converted to Report</dt><dd>{facets.total_converted_to_report}</dd></div>
            <div className="meta-item"><dt>Dismissed</dt><dd>{facets.total_dismissed}</dd></div>
          </div>

          <div className="filter-row" aria-label="Recommendation filters">
            <input
              type="text"
              className="filter-input"
              placeholder="Search recommendations..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="filter-input"
              aria-label="Category filter"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
            >
              {CATEGORIES.map((c) => (
                <option key={c.value || "all"} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
            <input
              type="text"
              className="filter-input"
              aria-label="Sector filter"
              placeholder="Sector (e.g. bfsi)"
              value={sector}
              onChange={(e) => setSector(e.target.value)}
            />
            <input
              type="text"
              className="filter-input"
              aria-label="Region filter"
              placeholder="Region (e.g. india)"
              value={region}
              onChange={(e) => setRegion(e.target.value)}
            />
            <select
              className="filter-input"
              aria-label="Severity filter"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="info">info</option>
              <option value="unknown">unknown</option>
            </select>
            <select
              className="filter-input"
              aria-label="Reliability filter"
              value={reliability}
              onChange={(e) => setReliability(e.target.value)}
            >
              <option value="">Reliability A–F</option>
              {["A", "B", "C", "D", "E", "F"].map((t) => (
                <option key={t} value={t}>
                  Tier {t}
                </option>
              ))}
            </select>
            <select
              className="filter-input"
              aria-label="Minimum confidence filter"
              value={minConfidence}
              onChange={(e) => setMinConfidence(e.target.value)}
            >
              <option value="">Min confidence</option>
              <option value="40">40%+</option>
              <option value="60">60%+</option>
              <option value="75">75%+</option>
            </select>
            <select
              className="filter-input"
              aria-label="Freshness filter"
              value={freshness}
              onChange={(e) => setFreshness(e.target.value)}
            >
              <option value="">All freshness</option>
              <option value="fresh">fresh</option>
              <option value="aging">aging</option>
              <option value="stale">stale</option>
              <option value="unknown">unknown</option>
            </select>
            <select
              className="filter-input"
              aria-label="Decision state filter"
              value={decisionState}
              onChange={(e) => setDecisionState(e.target.value)}
            >
              <option value="all">All states</option>
              <option value="active">active</option>
              <option value="new">new</option>
              <option value="accepted">accepted</option>
              <option value="bookmarked">bookmarked</option>
              <option value="converted_to_hunt">converted_to_hunt</option>
              <option value="converted_to_report">converted_to_report</option>
              <option value="dismissed">dismissed</option>
            </select>
          </div>

          {loading && items.length === 0 ? (
            <LoadingSkeleton rows={3} label="Loading recommendations..." />
          ) : items.length === 0 ? (
            <EmptyState
              title="No matching topic recommendations"
              description="No local intelligence records matched the current filters. Ingest feeds, advisories, IOCs, or entities first — zero fabricated topics are generated."
            />
          ) : (
            <div className="auth-form">
              {items.map((rec) => (
                <article key={rec.id} className="sub-card">
                  <div className="sub-card-header">
                    <div>
                      <div className="flag-row">
                        <span className="tiny-pill">{formatEnumLabel(rec.category)}</span>
                        <span className="tiny-pill tiny-pill-muted">Score {rec.relevance_score}/100</span>
                        <span className="tiny-pill tiny-pill-muted">Conf {rec.confidence}%</span>
                        <span className="tiny-pill tiny-pill-muted">{formatEnumLabel(rec.severity)}</span>
                        {rec.source_reliability && (
                          <span className="tiny-pill tiny-pill-muted">
                            Tier {formatEnumLabel(rec.source_reliability)}
                          </span>
                        )}
                        <span className="tiny-pill tiny-pill-muted">{formatEnumLabel(rec.data_freshness)}</span>
                        <EpistemicBadge label={rec.epistemic_label} />
                        {rec.decision && (
                          <span className="tiny-pill">Status: {formatEnumLabel(rec.decision.decision)}</span>
                        )}
                      </div>
                      <h3 className="sub-card-title">{rec.title}</h3>
                    </div>
                  </div>

                  <p className="revision-desc">
                    <span className="tiny-pill">Why It Matters</span> {rec.why_suggested}
                  </p>
                  <div className="revision-meta">
                    Window: {rec.date_range_start ?? "Not provided"} →{" "}
                    {rec.date_range_end ?? "Not provided"} · Report Template:{" "}
                    <strong>{formatEnumLabel(rec.recommended_template_key)}</strong>
                  </div>

                  <details>
                    <summary className="revision-meta">Scoring Breakdown</summary>
                    <div className="flag-row">
                      {Object.entries(rec.signal_breakdown).map(([k, v]) => (
                        <span key={k} className="tiny-pill tiny-pill-muted">
                          {formatEnumLabel(k)}: {v}
                        </span>
                      ))}
                    </div>
                  </details>

                  {rec.trigger_entities.length > 0 && (
                    <div>
                      <div className="revision-meta"><strong>Triggering Records:</strong></div>
                      <ul className="revision-list">
                        {rec.trigger_entities.map((t, idx) => {
                          const href = safeExternalUrl(t.reference_url);
                          return (
                            <li key={`${rec.id}-trig-${idx}`} className="revision-meta">
                              <span className="tiny-pill tiny-pill-muted">{t.entity_type}</span>{" "}
                              {t.defanged_value ? (
                                <code className="mono-strong">{t.defanged_value}</code>
                              ) : (
                                <span>{t.label}</span>
                              )}{" "}
                              · {t.source_name}
                              {href && !t.defanged_value && (
                                <>
                                  {" · "}
                                  <a href={href} target="_blank" rel="noopener noreferrer">
                                    Source Ref
                                  </a>
                                </>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  )}

                  {rec.suggested_questions.length > 0 && (
                    <div className="revision-meta">
                      <strong>Suggested Questions:</strong> {rec.suggested_questions.join(" | ")}
                    </div>
                  )}
                  {rec.recommended_pivots.length > 0 && (
                    <div className="revision-meta">
                      <strong>Recommended Pivots:</strong> {rec.recommended_pivots.join(" | ")}
                    </div>
                  )}
                  {rec.limitations && (
                    <div className="info-box" role="note">
                      <strong>Limitations:</strong> {rec.limitations}
                    </div>
                  )}

                  {canManage && (
                    <div className="action-row">
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleDecision(rec.id, "accepted")}
                      >
                        Accept
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleDecision(rec.id, "dismissed")}
                      >
                        Dismiss
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleDecision(rec.id, "bookmarked")}
                      >
                        Bookmark
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleConvertToHunt(rec.id)}
                      >
                        Start Hunt
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleConvertToReport(rec.id)}
                      >
                        Draft Report
                      </button>
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
