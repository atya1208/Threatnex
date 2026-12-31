import { FeedDetailDrawer, type FeedDrawerItem } from "../feeds/FeedDetailDrawer";
import { FeedSectionHeader, getIndiaRelevanceTag } from "../feeds/FeedSectionHeader";
import { useCallback, useEffect, useRef, useState } from "react";
import { QuickBookmarkButton } from "../bookmarks/QuickBookmarkButton";
import { downloadCsvFile } from "../../lib/csvExport";
import { getFrontendEnv } from "../../lib/env";
import { formatAnalystTimestamp } from "../../lib/timeFormat";
import type { AuthUser } from "../auth/types";

type GlobalScope = "international" | "all";
type ItemCategory = "cert_advisory" | "news" | "vulnerability" | "threat_research" | "ioc_feed";
type ThreatType =
  | "apt"
  | "ransomware"
  | "vulnerability"
  | "phishing"
  | "malware"
  | "supply_chain"
  | "advisory"
  | "general";
type SeverityHint = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type GlobalTriageStatus = "new" | "reviewed" | "archived";

interface GlobalFeedItem {
  id: string;
  organization_id: string | null;
  scope: "org" | "shared";
  source_id: string;
  source_name_snapshot: string;
  reliability_tier: string;
  external_id: string | null;
  canonical_url: string;
  title: string;
  summary: string | null;
  raw_categories: string[];
  region: string;
  category: ItemCategory;
  threat_type: ThreatType;
  severity_hint: SeverityHint;
  cve_ids: string[];
  triage_status: GlobalTriageStatus;
  published_at: string | null;
  collected_at: string;
  content_hash: string;
  epistemic_label: string;
}

interface FreshnessSummary {
  healthy: number;
  stale: number;
  failing: number;
  rate_limited: number;
  never_fetched: number;
}

interface GlobalFeedViewProps {
  mode?: "global" | "india";
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function classifyGlobalTone(title: string, summary: string | null): "red" | "amber" | "purple" | "sky" {
  const text = `${title} ${summary ?? ""}`.toLowerCase();
  if (/breach|leak|ransomware|stolen|attack|extort|wiper/.test(text)) return "red";
  if (/backdoor|zero-click|zero-day|cve-|exploit|vulnerab|rce|flaw/.test(text)) return "amber";
  if (/advisory|cert-in|certin|\bapt\b|malware|trojan|phishing|botnet/.test(text)) return "purple";
  return "sky";
}

function safeExternalUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function tierShort(tier: string): string {
  return tier ? `Tier ${tier.slice(0, 1).toUpperCase()}` : "Tier F";
}

function severityBadgeClass(sev: SeverityHint): string {
  if (sev === "critical" || sev === "high") return "epistemic-badge epistemic-hypothesis";
  if (sev === "medium") return "epistemic-badge epistemic-assessment";
  if (sev === "low" || sev === "info") return "epistemic-badge epistemic-claim";
  return "tiny-pill tiny-pill-muted";
}

function extractApiError(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    if (
      "error" in body &&
      body.error &&
      typeof body.error === "object" &&
      "message" in body.error &&
      typeof body.error.message === "string"
    ) {
      return body.error.message;
    }
    if ("detail" in body && typeof body.detail === "string") {
      return body.detail;
    }
  }
  return `Global feed request failed (HTTP ${status}).`;
}

export function GlobalFeedView({ currentUser, csrfToken, mode = "global" }: GlobalFeedViewProps) {
  const isIndiaMode = mode === "india";
  const [selectedItem, setSelectedItem] = useState<FeedDrawerItem | null>(null);
  const isMountedRef = useRef(true);
  const isAdmin = currentUser?.role === "admin";
  const canManageOrg = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<GlobalFeedItem[]>([]);
  const [freshness, setFreshness] = useState<FreshnessSummary>({
    healthy: 0,
    stale: 0,
    failing: 0,
    rate_limited: 0,
    never_fetched: 0,
  });
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [scope, setScope] = useState<GlobalScope>(isIndiaMode ? "all" : "international");
  const [regionFilter, setRegionFilter] = useState(isIndiaMode ? "india" : "");

  useEffect(() => {
    setScope(isIndiaMode ? "all" : "international");
    setRegionFilter(isIndiaMode ? "india" : "");
  }, [isIndiaMode]);
  const [categoryFilter, setCategoryFilter] = useState<"" | ItemCategory>("");
  const [threatFilter, setThreatFilter] = useState<"" | ThreatType>("");
  const [severityFilter, setSeverityFilter] = useState<"" | SeverityHint>("");
  const [triageFilter, setTriageFilter] = useState<"" | GlobalTriageStatus>("");
  const [searchQuery, setSearchQuery] = useState("");
  const [viewMode, setViewMode] = useState<"cards" | "table">("cards");
  const [pageSize, setPageSize] = useState<20 | 50 | 100>(50);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadFeed = useCallback(async () => {
    if (!currentUser) {
      setItems([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const params = new URLSearchParams();
      params.set("scope", scope);
      params.set("limit", String(pageSize));
      if (regionFilter.trim()) params.set("region", regionFilter.trim().toLowerCase());
      if (categoryFilter) params.set("category", categoryFilter);
      if (threatFilter) params.set("threat_type", threatFilter);
      if (severityFilter) params.set("severity_hint", severityFilter);
      if (triageFilter) params.set("triage_status", triageFilter);
      const q = searchQuery.trim();
      if (q) {
        if (/^CVE-\d{4}-\d+/i.test(q)) {
          params.set("cve_id", q);
        } else {
          params.set("search", q);
        }
      }

      const resp = await globalThis.fetch(`${apiBaseUrl}/global-feed/items?${params}`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        signal: controller.signal,
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { items: GlobalFeedItem[]; freshness: FreshnessSummary };
      if (!isMountedRef.current) return;
      const nowCutoff = Date.now() + 86_400_000;
      const effectiveTs = (it: GlobalFeedItem): number => {
        const pub = it.published_at ? new Date(it.published_at).getTime() : NaN;
        const col = it.collected_at ? new Date(it.collected_at).getTime() : 0;
        const safeCol = Number.isNaN(col) ? 0 : col;
        if (!Number.isNaN(pub) && pub <= nowCutoff) return pub;
        return safeCol;
      };
      const sorted = [...data.items].sort((a, b) => effectiveTs(b) - effectiveTs(a));
      setItems(sorted);
      setFreshness(data.freshness);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Global feed request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load global intelligence feed."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [
    currentUser,
    scope,
    regionFilter,
    categoryFilter,
    threatFilter,
    severityFilter,
    triageFilter,
    searchQuery,
    pageSize,
  ]);

  useEffect(() => {
    void loadFeed();
  }, [loadFeed]);

  const canTriage = (item: GlobalFeedItem): boolean => {
    if (item.scope === "shared") return isAdmin;
    return canManageOrg;
  };

  const handleFetchGlobal = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to fetch global feeds.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/global-feed/fetch`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as {
        sources_attempted: number;
        succeeded: number;
        failed: number;
        rate_limited: number;
        ssrf_blocked: number;
      };
      if (!isMountedRef.current) return;
      setNotice(
        `Global fetch done: ${data.sources_attempted} attempted, ${data.succeeded} ok, ${data.failed} failed, ${data.rate_limited} rate-limited, ${data.ssrf_blocked} blocked.`
      );
      await loadFeed();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to fetch global feeds.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleClassify = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to re-classify items.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/global-feed/classify`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { scanned: number; updated: number };
      if (!isMountedRef.current) return;
      setNotice(`Re-classified ${data.updated} of ${data.scanned} item(s).`);
      await loadFeed();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to re-classify items.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleTriage = async (item: GlobalFeedItem, nextStatus: GlobalTriageStatus) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to update triage status.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/global-feed/items/${item.id}/triage`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ triage_status: nextStatus }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(`Updated triage to ${nextStatus}.`);
      await loadFeed();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update triage.");
    }
  };

  return (
    <section className="status-card" aria-labelledby="global-feed-heading">
      <FeedSectionHeader
        activeTab={isIndiaMode ? "india-feed" : "global-feed"}
        title={isIndiaMode ? "India Threat Feed" : "Global Threat Feed"}
        purpose={
          isIndiaMode
            ? "India-focused intelligence, local sector incidents, and regional CERT-In relevance."
            : "International threat intelligence, vulnerabilities, and global campaign tracking."
        }
      />
      <div className="status-header">
        <div>
          <h2 id="global-feed-heading" className="panel-title">
            {window.location.hash.includes("india-feed")
              ? "India Threat Intelligence Feed"
              : "Global Intelligence Feed"}
          </h2>
          <p className="panel-subtitle">
            {window.location.hash.includes("india-feed")
              ? "India-focused CTI stream (CERT-In, NCIIPC, RBI, SEBI, MeitY & regional advisories) sorted newest-first with severity triage and source provenance."
              : "International CTI stream (CISA, NVD, Feodo Tracker, BleepingComputer, The Hacker News) sorted newest-first with severity triage and source provenance."}
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManageOrg && (
              <>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleFetchGlobal()}
                  disabled={busy}
                >
                  Fetch Global Feeds
                </button>
                <button
                  type="button"
                  className="action-btn action-btn-secondary"
                  onClick={() => void handleClassify()}
                  disabled={busy}
                >
                  Re-classify Items
                </button>
              </>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              disabled={items.length === 0}
              onClick={() =>
                downloadCsvFile(
                  "global-feed.csv",
                  ["Title", "Source", "Category", "Severity", "Triage", "Published"],
                  items.map((it) => [
                    it.title,
                    it.source_name_snapshot,
                    it.category,
                    it.severity_hint,
                    it.triage_status,
                    it.published_at ?? "",
                  ])
                )
              }
            >
              Export CSV
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadFeed()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to inspect international intelligence feeds.</p>
      )}

      {currentUser && !canManageOrg && (
        <p className="muted-line">
          Read-only viewer access: analysts/admins are required to fetch, classify, or triage.
        </p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Global Feed Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Source freshness and health">
            <div className="meta-item">
              <dt>Healthy</dt>
              <dd>{freshness.healthy}</dd>
            </div>
            <div className="meta-item">
              <dt>Stale</dt>
              <dd>{freshness.stale}</dd>
            </div>
            <div className="meta-item">
              <dt>Failing</dt>
              <dd>{freshness.failing}</dd>
            </div>
            <div className="meta-item">
              <dt>Rate Limited</dt>
              <dd>{freshness.rate_limited}</dd>
            </div>
            <div className="meta-item">
              <dt>Never Fetched</dt>
              <dd>{freshness.never_fetched}</dd>
            </div>
          </div>

          <div className="filter-row">
            <label className="form-field">
              <span>Scope</span>
              <select
                className="filter-input"
                value={scope}
                onChange={(e) => setScope(e.target.value as GlobalScope)}
              >
                <option value="international">international</option>
                <option value="all">all</option>
              </select>
            </label>

            <label className="form-field">
              <span>Region</span>
              <input
                type="text"
                className="filter-input"
                value={regionFilter}
                onChange={(e) => setRegionFilter(e.target.value)}
                placeholder="global, us, eu..."
              />
            </label>

            <label className="form-field">
              <span>Category</span>
              <select
                className="filter-input"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as "" | ItemCategory)}
              >
                <option value="">All categories</option>
                <option value="news">news</option>
                <option value="vulnerability">vulnerability</option>
                <option value="threat_research">threat_research</option>
                <option value="ioc_feed">ioc_feed</option>
                <option value="cert_advisory">cert_advisory</option>
              </select>
            </label>

            <label className="form-field">
              <span>Threat Type</span>
              <select
                className="filter-input"
                value={threatFilter}
                onChange={(e) => setThreatFilter(e.target.value as "" | ThreatType)}
              >
                <option value="">All threat types</option>
                <option value="ransomware">ransomware</option>
                <option value="apt">apt</option>
                <option value="vulnerability">vulnerability</option>
                <option value="phishing">phishing</option>
                <option value="malware">malware</option>
                <option value="supply_chain">supply_chain</option>
                <option value="advisory">advisory</option>
                <option value="general">general</option>
              </select>
            </label>

            <label className="form-field">
              <span>Severity Hint</span>
              <select
                className="filter-input"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as "" | SeverityHint)}
              >
                <option value="">All severities</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
                <option value="info">info</option>
                <option value="unknown">unknown</option>
              </select>
            </label>

            <label className="form-field" style={{ flex: "0 1 130px" }}>
              <span>Rows per page</span>
              <select
                className="filter-input"
                aria-label="Rows per page"
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value) as 20 | 50 | 100)}
              >
                <option value={20}>20</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </label>

            <label className="form-field">
              <span>Triage</span>
              <select
                className="filter-input"
                value={triageFilter}
                onChange={(e) => setTriageFilter(e.target.value as "" | GlobalTriageStatus)}
              >
                <option value="">All triage states</option>
                <option value="new">new</option>
                <option value="reviewed">reviewed</option>
                <option value="archived">archived</option>
              </select>
            </label>

            <label className="form-field">
              <span>CVE / Keyword Search</span>
              <input
                type="text"
                className="filter-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="CVE-2026-... or keyword"
              />
            </label>
          </div>

          {loading && items.length === 0 ? (
            <p className="muted-line">Loading international feed items...</p>
          ) : items.length === 0 ? (
            <p className="muted-line">No global feed items match the current filters.</p>
          ) : (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.65rem" }}>
                <span className="muted-line">Showing {items.length} item(s)</span>
                <div role="group" aria-label="Global feed view mode" style={{ display: "inline-flex", gap: "0.25rem" }}>
                  <button
                    type="button"
                    className={`action-btn action-btn-compact ${viewMode === "cards" ? "" : "action-btn-secondary"}`}
                    onClick={() => setViewMode("cards")}
                    aria-pressed={viewMode === "cards"}
                  >
                    Cards
                  </button>
                  <button
                    type="button"
                    className={`action-btn action-btn-compact ${viewMode === "table" ? "" : "action-btn-secondary"}`}
                    onClick={() => setViewMode("table")}
                    aria-pressed={viewMode === "table"}
                  >
                    Table
                  </button>
                </div>
              </div>
              {viewMode === "cards" ? (
                <div className="feed-news-grid">
                  {items.map((item) => {
                    const href = safeExternalUrl(item.canonical_url);
                    const tone = classifyGlobalTone(item.title, item.summary);
                    return (
                      <article
                        key={item.id}
                        className={`feed-news-card feed-tone-${tone}`}
                        style={{ cursor: "pointer" }}
                        onClick={(e) => {
                          if ((e.target as HTMLElement).closest("a, button, select, input")) return;
                          setSelectedItem(item as unknown as FeedDrawerItem);
                        }}
                      >
                        <div className="feed-news-card-top">
                          <span className="tiny-pill">
                            {item.source_name_snapshot} ({tierShort(item.reliability_tier)})
                          </span>
                          <span className={severityBadgeClass(item.severity_hint)}>
                            {item.severity_hint}
                          </span>
                        </div>
                        <div className="feed-news-card-body">
                          <h4 className="feed-news-card-title">
                            {href ? (
                              <a
                                href={href}
                                target="_blank"
                                rel="noopener noreferrer"
                                style={{ color: "inherit", textDecoration: "none" }}
                              >
                                {isIndiaMode && (() => {
                            const rel = getIndiaRelevanceTag(item);
                            return (
                              <span className={`mr-2 inline-flex rounded px-1.5 py-0.5 text-[10px] font-semibold ${rel.tone}`}>
                                {rel.label}
                              </span>
                            );
                          })()}
                          {item.title}
                              </a>
                            ) : (
                              item.title
                            )}
                          </h4>
                          {item.summary && (
                            <p className="feed-news-card-summary">{item.summary}</p>
                          )}
                          <div className="flag-row">
                            <span className="tiny-pill tiny-pill-muted">{item.threat_type}</span>
                            <span className="tiny-pill tiny-pill-muted">{item.region}</span>
                            {item.cve_ids.slice(0, 2).map((cve) => (
                              <span key={cve} className="tiny-pill">
                                {cve}
                              </span>
                            ))}
                          </div>
                        </div>
                        <div className="feed-news-card-footer" style={{ flexWrap: "wrap" }}>
                          <span className="feed-news-card-meta">
                            {formatAnalystTimestamp(item.published_at ?? item.collected_at, "IST")}
                          </span>
                          <div style={{ display: "flex", alignItems: "center", gap: "0.35rem" }}>
                            {canTriage(item) ? (
                              <select
                                aria-label={`Triage status for ${item.title}`}
                                className="filter-input compact-select"
                                value={item.triage_status}
                                onChange={(e) =>
                                  void handleTriage(item, e.target.value as GlobalTriageStatus)
                                }
                              >
                                <option value="new">new</option>
                                <option value="reviewed">reviewed</option>
                                <option value="archived">archived</option>
                              </select>
                            ) : (
                              <span className="tiny-pill tiny-pill-muted">{item.triage_status}</span>
                            )}
                            <QuickBookmarkButton
                              recordType="intel_item"
                              recordId={item.id}
                              csrfToken={csrfToken}
                              canManage={canManageOrg}
                            />
                          </div>
                        </div>
                      </article>
                    );
                  })}
                </div>
              ) : (
            <ul className="revision-list">
              {items.map((item) => {
                const href = safeExternalUrl(item.canonical_url);
                return (
                  <li key={item.id} className="revision-item">
                    <div className="revision-top">
                      {href ? (
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mono-strong"
                        >
                          {item.title}
                        </a>
                      ) : (
                        <span className="mono-strong">{item.title}</span>
                      )}
                      <span className={severityBadgeClass(item.severity_hint)}>
                        {item.severity_hint}
                      </span>
                      <span className="tiny-pill">{item.threat_type}</span>
                      <span className="epistemic-badge epistemic-claim">
                        {item.epistemic_label}
                      </span>
                    </div>
                    {item.summary && <p className="revision-desc">{item.summary}</p>}
                    <div className="flag-row">
                      <span className="tiny-pill tiny-pill-muted">
                        {item.source_name_snapshot} ({tierShort(item.reliability_tier)})
                      </span>
                      <span className="tiny-pill tiny-pill-muted">{item.region}</span>
                      {item.cve_ids.map((cve) => (
                        <span key={cve} className="tiny-pill">
                          {cve}
                        </span>
                      ))}
                    </div>
                    <div className="action-row">
                      <span className="revision-meta">
                        Published: {formatAnalystTimestamp(item.published_at, "IST")} · Collected:{" "}
                        {formatAnalystTimestamp(item.collected_at, "IST")}
                      </span>
                      {canTriage(item) ? (
                        <select
                          aria-label={`Triage status for ${item.title}`}
                          className="filter-input compact-select"
                          value={item.triage_status}
                          onChange={(e) =>
                            void handleTriage(item, e.target.value as GlobalTriageStatus)
                          }
                        >
                          <option value="new">new</option>
                          <option value="reviewed">reviewed</option>
                          <option value="archived">archived</option>
                        </select>
                      ) : (
                        <span className="tiny-pill tiny-pill-muted">{item.triage_status}</span>
                      )}
                      <QuickBookmarkButton
                        recordType="intel_item"
                        recordId={item.id}
                        csrfToken={csrfToken}
                        canManage={canManageOrg}
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
              )}
            </>
          )}
        </>
      )}
    
      <FeedDetailDrawer
        item={selectedItem}
        isIndiaMode={isIndiaMode}
        onClose={() => setSelectedItem(null)}
      />
    </section>
  );
}
