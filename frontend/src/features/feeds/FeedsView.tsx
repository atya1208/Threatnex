import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { IconClose } from "../../components/ui/Icons";
import {
  formatTimestamp,
  isTimestampInDateRange,
  type DisplayTimezone,
} from "../../lib/dateTime";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface IntelligenceItem {
  id: string;
  organization_id: string | null;
  source_id: string;
  source_name_snapshot: string;
  external_id: string | null;
  canonical_url: string;
  title: string;
  summary: string | null;
  raw_categories: string[];
  published_at: string | null;
  collected_at: string;
  content_hash: string;
  epistemic_label: string;
}

interface FeedFetchRun {
  id: string;
  organization_id: string | null;
  source_id: string;
  triggered_by_user_id: string | null;
  status: "ok" | "error" | "rate_limited" | "ssrf_blocked";
  http_status: number | null;
  items_fetched: number;
  items_created: number;
  items_skipped: number;
  duration_ms: number;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
}

interface SourceSummary {
  id: string;
  name: string;
  scope: "org" | "shared";
  source_type: string;
  is_enabled: boolean;
  last_status: string;
}

interface FeedsViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

type FeedTab = "items" | "runs" | "sources";

function classifyNewsCardTone(title: string, summary: string | null): "red" | "amber" | "purple" | "sky" {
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

function statusLabel(status: string): string {
  if (status === "ok") return "Live";
  if (status === "never_fetched") return "Pending";
  return "Unavailable";
}

function statusBadgeClass(status: string): string {
  if (status === "ok") return "epistemic-badge epistemic-fact";
  if (status === "rate_limited") return "epistemic-badge epistemic-assessment";
  return "epistemic-badge epistemic-hypothesis";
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
  return `Feed request failed (HTTP ${status}).`;
}

export function FeedsView({ currentUser, csrfToken }: FeedsViewProps) {
  const isMountedRef = useRef(true);
  const isAdmin = currentUser?.role === "admin";
  const canManageOrg = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [activeTab, setActiveTab] = useState<FeedTab>("items");
  const [itemsViewMode, setItemsViewMode] = useState<"cards" | "table">("cards");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState<50 | 100 | 200 | 500>(100);
  const [items, setItems] = useState<IntelligenceItem[]>([]);
  const [runs, setRuns] = useState<FeedFetchRun[]>([]);
  const [sources, setSources] = useState<SourceSummary[]>([]);
  const [sourceFilter, setSourceFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [runStatusFilter, setRunStatusFilter] = useState("");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [timezone, setTimezone] = useState<DisplayTimezone>("IST");
  const [compactDates, setCompactDates] = useState(false);
  const [savingBookmark, setSavingBookmark] = useState(false);
  const [selectedItem, setSelectedItem] = useState<IntelligenceItem | null>(null);
  const [selectedRun, setSelectedRun] = useState<FeedFetchRun | null>(null);
  const [loading, setLoading] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedItem) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelectedItem(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedItem]);

  useEffect(() => {
    setPage(0);
  }, [searchQuery, sourceFilter, fromDate, toDate]);

  const handleSaveBookmark = async (item: IntelligenceItem) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to save bookmarks.");
      return;
    }
    setSavingBookmark(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          record_type: "intel_item",
          intel_item_id: item.id,
        }),
      });
      if (resp.status === 409) {
        if (isMountedRef.current) setNotice(`Already bookmarked: ${item.title}`);
        return;
      }
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (isMountedRef.current) setNotice(`Saved to Bookmarks: ${item.title}`);
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(err instanceof Error ? err.message : "Failed to save bookmark.");
      }
    } finally {
      if (isMountedRef.current) setSavingBookmark(false);
    }
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setSourceFilter("");
    setRunStatusFilter("");
    setFromDate("");
    setToDate("");
    setPage(0);
  };

  const loadFeeds = useCallback(async () => {
    if (!currentUser) {
      setItems([]);
      setRuns([]);
      setSources([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const params = new URLSearchParams();
      if (sourceFilter) params.set("source_id", sourceFilter);
      params.set("limit", String(pageSize));
      const q = params.size ? `?${params}` : "";

      const [itemsResp, runsResp, sourcesResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/feeds/items${q}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
        globalThis.fetch(`${apiBaseUrl}/feeds/runs${q}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
        globalThis.fetch(`${apiBaseUrl}/sources?limit=100`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
      ]);

      if (!itemsResp.ok) {
        const b = await itemsResp.json().catch(() => null);
        throw new Error(extractApiError(b, itemsResp.status));
      }
      if (!runsResp.ok) {
        const b = await runsResp.json().catch(() => null);
        throw new Error(extractApiError(b, runsResp.status));
      }
      if (!sourcesResp.ok) {
        const b = await sourcesResp.json().catch(() => null);
        throw new Error(extractApiError(b, sourcesResp.status));
      }

      const itemsJson = (await itemsResp.json()) as { items: IntelligenceItem[] };
      const runsJson = (await runsResp.json()) as { items: FeedFetchRun[] };
      const sourcesJson = (await sourcesResp.json()) as { items: SourceSummary[] };
      if (!isMountedRef.current) return;
      setItems(itemsJson.items);
      setRuns(runsJson.items);
      setSources(sourcesJson.items);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Feed data request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load feed ingestion data."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, sourceFilter, pageSize]);

  useEffect(() => {
    void loadFeeds();
  }, [loadFeeds]);

  const canTriggerFetch = (src: SourceSummary): boolean => {
    if (src.source_type === "manual" || !src.is_enabled) return false;
    return src.scope === "shared" ? isAdmin : canManageOrg;
  };

  const handleFetchSingle = async (src: SourceSummary) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to fetch feeds.");
      return;
    }
    setFetching(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/feeds/sources/${src.id}/fetch`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const run = body as FeedFetchRun;
      if (!isMountedRef.current) return;
      setNotice(
        `${src.name}: ${run.status} (${run.items_created} created, ${run.items_skipped} skipped).`
      );
      await loadFeeds();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to fetch feed.");
    } finally {
      if (isMountedRef.current) setFetching(false);
    }
  };

  const handleFetchEnabled = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to fetch enabled feeds.");
      return;
    }
    setFetching(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/feeds/fetch-enabled`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { total_sources_attempted: number };
      if (!isMountedRef.current) return;
      setNotice(`Batch fetch finished for ${data.total_sources_attempted} enabled source(s).`);
      await loadFeeds();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to run batch fetch.");
    } finally {
      if (isMountedRef.current) setFetching(false);
    }
  };

  const sourceNameById = new Map(sources.map((s) => [s.id, s.name]));
  const selectedSourceObj = sources.find((s) => s.id === sourceFilter) ?? null;
  const visibleItems = items
    .filter((item) => {
      const refTs = item.published_at ?? item.collected_at;
      if (!isTimestampInDateRange(refTs, fromDate, toDate)) return false;
      const q = searchQuery.trim().toLowerCase();
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        (item.summary ?? "").toLowerCase().includes(q) ||
        item.source_name_snapshot.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      const aPub = a.published_at ? new Date(a.published_at).getTime() : Infinity;
      const aCol = a.collected_at ? new Date(a.collected_at).getTime() : 0;
      const bPub = b.published_at ? new Date(b.published_at).getTime() : Infinity;
      const bCol = b.collected_at ? new Date(b.collected_at).getTime() : 0;
      const ta = Math.min(Number.isNaN(aPub) ? Infinity : aPub, Number.isNaN(aCol) ? 0 : aCol);
      const tb = Math.min(Number.isNaN(bPub) ? Infinity : bPub, Number.isNaN(bCol) ? 0 : bCol);
      return tb - ta;
    });
  const totalPages = Math.max(1, Math.ceil(visibleItems.length / pageSize));
  const currentPage = Math.min(page, totalPages - 1);
  const pagedItems = visibleItems.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  const visibleRuns = runs.filter((r) => !runStatusFilter || r.status === runStatusFilter);
  const visibleSources = sources.filter((s) => {
    if (sourceFilter && s.id !== sourceFilter) return false;
    if (runStatusFilter && s.last_status !== runStatusFilter) return false;
    return true;
  });

  const handleRepairCatalog = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Please refresh your session.");
      return;
    }
    setFetching(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/sources/repair-catalog`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as {
        checked: number;
        updated_urls: number;
        activated_count: number;
        disabled_count: number;
      };
      if (!isMountedRef.current) return;
      setNotice(
        `Sync complete: ${data.updated_urls} URLs repaired, ${data.activated_count} working feeds activated, ${data.disabled_count} non-RSS disabled.`
      );
      await loadFeeds();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Catalog repair failed.");
    } finally {
      if (isMountedRef.current) setFetching(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="feeds-heading">
      <div className="status-header">
        <div>
          <h2 id="feeds-heading" className="panel-title">
            Threat Feed Ingestion
          </h2>
          <p className="panel-subtitle">
            SSRF-guarded RSS, Atom, and JSON feeds with SHA-256 deduplication and provenance snapshots.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {isAdmin && (
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => void handleRepairCatalog()}
                disabled={fetching}
              >
                Sync &amp; Activate Working Feeds
              </button>
            )}
            {canManageOrg && (
              <button
                type="button"
                className="btn-neon btn-neon-emerald"
                onClick={() => void handleFetchEnabled()}
                disabled={fetching}
              >
                {fetching ? "Fetching..." : "Fetch Enabled"}
              </button>
            )}
            <button
              type="button"
              className="btn-neon btn-neon-cyan"
              onClick={() => void loadFeeds()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh Feeds"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to inspect ingested intelligence items and fetch runs.</p>
      )}

      {currentUser && !canManageOrg && (
        <p className="muted-line">
          Read-only viewer access: analysts/admins are required to trigger feed fetches.
        </p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Feed Engine Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="filter-row feeds-filter-bar">
            <label className="form-field" style={{ flex: "1 1 200px" }}>
              <span>Search Intelligence</span>
              <input
                type="search"
                className="filter-input"
                placeholder="Filter by title, summary, or source..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </label>
            <label className="form-field" style={{ flex: "0 1 220px" }}>
              <span>Filter by Source</span>
              <select
                className="filter-input"
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
              >
                <option value="">All Sources</option>
                {sources.map((src) => (
                  <option key={src.id} value={src.id}>
                    {src.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field" style={{ flex: "0 1 160px" }}>
              <span>Run Status</span>
              <select
                className="filter-input"
                value={runStatusFilter}
                onChange={(e) => setRunStatusFilter(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="ok">OK</option>
                <option value="rate_limited">Rate Limited</option>
                <option value="error">Error</option>
                <option value="ssrf_blocked">SSRF Blocked</option>
              </select>
            </label>
            <label className="form-field" style={{ flex: "0 1 148px" }}>
              <span>From Date</span>
              <input
                type="date"
                className="filter-input"
                aria-label="From date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
              />
            </label>
            <label className="form-field" style={{ flex: "0 1 148px" }}>
              <span>To Date</span>
              <input
                type="date"
                className="filter-input"
                aria-label="To date"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
              />
            </label>
            <label className="form-field" style={{ flex: "0 1 130px" }}>
              <span>Rows per page</span>
              <select
                className="filter-input"
                aria-label="Rows per page"
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value) as 50 | 100 | 200 | 500);
                  setPage(0);
                }}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={200}>200</option>
                <option value={500}>500</option>
              </select>
            </label>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setTimezone((tz) => (tz === "IST" ? "UTC" : "IST"))}
              aria-label="Toggle display timezone"
            >
              {timezone}
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setCompactDates((c) => !c)}
              aria-pressed={compactDates}
            >
              {compactDates ? "Compact Time" : "Full Time"}
            </button>
            <button
              type="button"
              className="btn-neon btn-neon-cyan"
              style={{ padding: "0.35rem 0.75rem", fontSize: "0.78rem" }}
              onClick={() => {
                setPage(0);
                void loadFeeds();
              }}
              disabled={loading}
            >
              Apply / Search
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={handleResetFilters}
            >
              Reset Filters
            </button>
            {canManageOrg && selectedSourceObj && (
              <button
                type="button"
                className="btn-neon btn-neon-emerald"
                disabled={fetching || !canTriggerFetch(selectedSourceObj)}
                onClick={() => void handleFetchSingle(selectedSourceObj)}
              >
                Fetch Selected Source
              </button>
            )}
          </div>

          <div className="feeds-tabs" role="tablist" aria-label="Feed engine sections">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "items"}
              className={`about-tab-btn ${activeTab === "items" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("items")}
            >
              Ingested Items <span className="tiny-pill tiny-pill-muted">{visibleItems.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "runs"}
              className={`about-tab-btn ${activeTab === "runs" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("runs")}
            >
              Fetch Runs <span className="tiny-pill tiny-pill-muted">{visibleRuns.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "sources"}
              className={`about-tab-btn ${activeTab === "sources" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("sources")}
            >
              Sources Status <span className="tiny-pill tiny-pill-muted">{visibleSources.length}</span>
            </button>
          </div>

          {activeTab === "items" && (
            <div className="sub-card">
              <div className="sub-card-header" style={{ flexWrap: "wrap", gap: "0.75rem" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
                  <h3 className="sub-card-title">
                    Ingested Intelligence Items ({visibleItems.length})
                  </h3>
                  <div role="group" aria-label="Items view mode" style={{ display: "inline-flex", gap: "0.25rem" }}>
                    <button
                      type="button"
                      className={`action-btn action-btn-compact ${itemsViewMode === "cards" ? "" : "action-btn-secondary"}`}
                      onClick={() => setItemsViewMode("cards")}
                      aria-pressed={itemsViewMode === "cards"}
                    >
                      Cards
                    </button>
                    <button
                      type="button"
                      className={`action-btn action-btn-compact ${itemsViewMode === "table" ? "" : "action-btn-secondary"}`}
                      onClick={() => setItemsViewMode("table")}
                      aria-pressed={itemsViewMode === "table"}
                    >
                      Table
                    </button>
                  </div>
                </div>
                {visibleItems.length > pageSize && (
                  <div className="feeds-pagination">
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      disabled={currentPage === 0}
                      onClick={() => setPage((p) => Math.max(0, p - 1))}
                    >
                      Previous
                    </button>
                    <span className="muted-line mono-strong">
                      Page {currentPage + 1} / {totalPages}
                    </span>
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      disabled={currentPage >= totalPages - 1}
                      onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                    >
                      Next
                    </button>
                  </div>
                )}
              </div>
              {loading && pagedItems.length === 0 ? (
                <p className="muted-line">Loading intelligence items...</p>
              ) : pagedItems.length === 0 ? (
                <p className="muted-line">No intelligence items collected yet.</p>
              ) : itemsViewMode === "cards" ? (
                <div className="feed-news-grid">
                  {pagedItems.map((item) => {
                    const href = safeExternalUrl(item.canonical_url);
                    const active = selectedItem?.id === item.id;
                    const tone = classifyNewsCardTone(item.title, item.summary);
                    return (
                      <article
                        key={item.id}
                        className={`feed-news-card feed-tone-${tone}${active ? " feed-news-card-active" : ""}`}
                        onClick={() => setSelectedItem(item)}
                      >
                        <div className="feed-news-card-top">
                          <span className="tiny-pill">{item.source_name_snapshot}</span>
                          <span className="epistemic-badge epistemic-claim">
                            {item.epistemic_label}
                          </span>
                        </div>
                        <div className="feed-news-card-body">
                          <h4 className="feed-news-card-title">{item.title}</h4>
                          {item.summary && (
                            <p className="feed-news-card-summary">{item.summary}</p>
                          )}
                        </div>
                        <div className="feed-news-card-footer">
                          <span className="feed-news-card-meta">
                            {formatTimestamp(item.published_at ?? item.collected_at, timezone, {
                              compact: true,
                              fallback: "—",
                            })}
                          </span>
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="feed-read-btn"
                              onClick={(e) => e.stopPropagation()}
                            >
                              Read Article →
                            </a>
                          ) : (
                            <span className="feed-news-card-meta">No URL</span>
                          )}
                        </div>
                      </article>
                    );
                  })}
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="schema-table" style={{ fontSize: "12.5px" }}>
                    <thead>
                      <tr>
                        <th>Published / Collected</th>
                        <th>Source</th>
                        <th>Title &amp; Summary</th>
                        <th>Label</th>
                      </tr>
                    </thead>
                    <tbody>
                      {pagedItems.map((item) => {
                        const href = safeExternalUrl(item.canonical_url);
                        const active = selectedItem?.id === item.id;
                        return (
                          <tr
                            key={item.id}
                            onClick={() => setSelectedItem(item)}
                            style={{
                              cursor: "pointer",
                              background: active ? "var(--accent-soft)" : undefined,
                            }}
                          >
                            <td style={{ whiteSpace: "nowrap", fontFamily: "var(--font-mono)" }}>
                              <div>
                                Published:{" "}
                                {formatTimestamp(item.published_at, timezone, {
                                  compact: compactDates,
                                  fallback: "Not provided",
                                })}
                              </div>
                              <div className="muted-line" style={{ fontSize: "11px" }}>
                                {formatTimestamp(item.collected_at, timezone, {
                                  compact: compactDates,
                                  fallback: "—",
                                })}
                              </div>
                            </td>
                            <td style={{ whiteSpace: "nowrap" }}>{item.source_name_snapshot}</td>
                            <td>
                              {href ? (
                                <a
                                  href={href}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="mono-strong"
                                  onClick={(e) => e.stopPropagation()}
                                >
                                  {item.title}
                                </a>
                              ) : (
                                <span className="mono-strong">{item.title}</span>
                              )}
                              {item.summary && (
                                <div className="revision-desc" style={{ marginTop: "2px" }}>
                                  {item.summary.slice(0, 180)}
                                </div>
                              )}
                            </td>
                            <td>
                              <span className="epistemic-badge epistemic-claim">
                                {item.epistemic_label}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {activeTab === "runs" && (
            <div className="sub-card">
              <h3 className="sub-card-title">Fetch Runs &amp; Health</h3>
              {visibleRuns.length === 0 ? (
                <p className="muted-line">No fetch runs recorded yet.</p>
              ) : (
                <div className="table-scroll">
                  <table className="schema-table" style={{ fontSize: "12.5px" }}>
                    <thead>
                      <tr>
                        <th>Source</th>
                        <th>Status</th>
                        <th>HTTP</th>
                        <th>Fetched / Created / Skipped</th>
                        <th>Duration</th>
                        <th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleRuns.map((run) => (
                        <tr key={run.id}>
                          <td>{sourceNameById.get(run.source_id) ?? run.source_id}</td>
                          <td>
                            <span className={statusBadgeClass(run.status)}>
                              {statusLabel(run.status)}
                            </span>
                          </td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>{run.http_status ?? "—"}</td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>
                            {run.items_fetched} / {run.items_created} / {run.items_skipped}
                          </td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>{run.duration_ms} ms</td>
                          <td>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              onClick={() => setSelectedRun(run)}
                            >
                              Details
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {activeTab === "sources" && (
            <div className="sub-card">
              <h3 className="sub-card-title">Sources Status</h3>
              {visibleSources.length === 0 ? (
                <p className="muted-line">No sources match the active filter.</p>
              ) : (
                <div className="table-scroll">
                  <table className="schema-table" style={{ fontSize: "12.5px" }}>
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Scope</th>
                        <th>Type</th>
                        <th>Enabled</th>
                        <th>Last Status</th>
                        {canManageOrg && <th>Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {visibleSources.map((src) => (
                        <tr key={src.id}>
                          <td className="mono-strong">{src.name}</td>
                          <td>
                            <span className="tiny-pill tiny-pill-muted">{src.scope}</span>
                          </td>
                          <td style={{ fontFamily: "var(--font-mono)" }}>{src.source_type}</td>
                          <td>{src.is_enabled ? "Yes" : "No"}</td>
                          <td>
                            <span className={statusBadgeClass(src.last_status)}>
                              {statusLabel(src.last_status)}
                            </span>
                          </td>
                          {canManageOrg && (
                            <td>
                              <button
                                type="button"
                                className="btn-neon btn-neon-emerald"
                                style={{ padding: "0.28rem 0.62rem", fontSize: "0.74rem" }}
                                disabled={fetching || !canTriggerFetch(src)}
                                onClick={() => void handleFetchSingle(src)}
                              >
                                Fetch
                              </button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {selectedItem && (
        <div
          className="slide-drawer-backdrop"
          onClick={() => setSelectedItem(null)}
          role="presentation"
        >
          <aside
            className="slide-drawer-panel bento-drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Intelligence item provenance drawer"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="status-header">
              <h3 className="sub-card-title">{selectedItem.title}</h3>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setSelectedItem(null)}
                aria-label="Close provenance drawer"
              >
                <IconClose size={14} />
                Close
              </button>
            </div>
            {selectedItem.summary && <p className="revision-desc">{selectedItem.summary}</p>}
            <dl className="compact-dl">
              <div>
                <dt>Source Snapshot</dt>
                <dd>{selectedItem.source_name_snapshot}</dd>
              </div>
              <div>
                <dt>Epistemic Label</dt>
                <dd>{selectedItem.epistemic_label}</dd>
              </div>
              <div>
                <dt>Published</dt>
                <dd>
                  {formatTimestamp(selectedItem.published_at, timezone, {
                    compact: false,
                    fallback: "Not provided",
                  })}
                </dd>
              </div>
              <div>
                <dt>Collected</dt>
                <dd>
                  {formatTimestamp(selectedItem.collected_at, timezone, {
                    compact: false,
                    fallback: "—",
                  })}
                </dd>
              </div>
              <div>
                <dt>SHA-256 Hash</dt>
                <dd className="mono-strong" style={{ wordBreak: "break-all" }}>
                  {selectedItem.content_hash}
                </dd>
              </div>
              {selectedItem.raw_categories.length > 0 && (
                <div>
                  <dt>Categories</dt>
                  <dd>{selectedItem.raw_categories.join(", ")}</dd>
                </div>
              )}
            </dl>
            <div className="action-row" style={{ flexWrap: "wrap" }}>
              {canManageOrg && (
                <button
                  type="button"
                  className="btn-neon btn-neon-emerald"
                  disabled={savingBookmark}
                  onClick={() => void handleSaveBookmark(selectedItem)}
                >
                  {savingBookmark ? "Saving..." : "Save to Bookmarks"}
                </button>
              )}
              <button
                type="button"
                className="btn-neon btn-neon-violet"
                onClick={() => {
                  const seedId = encodeURIComponent(selectedItem.id);
                  setSelectedItem(null);
                  window.location.hash = `#/hunting-room?seed_type=intel_item&seed_id=${seedId}`;
                }}
              >
                Investigate in Hunting Room
              </button>
              <a
                href="#/threat-actors"
                className="btn-neon btn-neon-cyan"
                onClick={() => setSelectedItem(null)}
              >
                Threat Actors
              </a>
              <a
                href="#/malware"
                className="btn-neon btn-neon-cyan"
                onClick={() => setSelectedItem(null)}
              >
                Malware
              </a>
              <a
                href="#/vulnerabilities"
                className="btn-neon btn-neon-cyan"
                onClick={() => setSelectedItem(null)}
              >
                CVEs
              </a>
              <a
                href="#/reports"
                className="btn-neon btn-neon-emerald"
                onClick={() => setSelectedItem(null)}
              >
                Report Studio
              </a>
              {safeExternalUrl(selectedItem.canonical_url) && (
                <a
                  href={safeExternalUrl(selectedItem.canonical_url) ?? "#"}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn-neon btn-neon-cyan"
                >
                  Open Source URL ↗
                </a>
              )}
            </div>
          </aside>
        </div>
      )}

      {selectedRun &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Fetch run technical details"
            style={{
              position: "fixed",
              inset: 0,
              zIndex: 9999,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              background: "rgba(15, 23, 42, 0.55)",
              backdropFilter: "blur(4px)",
              padding: "24px",
            }}
            onClick={() => setSelectedRun(null)}
          >
            <div
              className="sub-card"
              style={{
                position: "relative",
                width: "100%",
                maxWidth: "520px",
                maxHeight: "85vh",
                overflowY: "auto",
                padding: "1.25rem",
                gap: "0.75rem",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="status-header">
                <h3 className="sub-card-title">
                  {sourceNameById.get(selectedRun.source_id) ?? "Fetch Run Details"}
                </h3>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  onClick={() => setSelectedRun(null)}
                >
                  Close
                </button>
              </div>
              <div className="meta-grid">
                <div className="meta-item"><dt>Status</dt><dd>{statusLabel(selectedRun.status)} ({selectedRun.status})</dd></div>
                <div className="meta-item"><dt>HTTP</dt><dd>{selectedRun.http_status ?? "—"}</dd></div>
                <div className="meta-item"><dt>Duration</dt><dd>{selectedRun.duration_ms} ms</dd></div>
                <div className="meta-item"><dt>Items</dt><dd>{selectedRun.items_fetched} / {selectedRun.items_created} / {selectedRun.items_skipped}</dd></div>
              </div>
              {selectedRun.error_message && (
                <div className="error-box">
                  <strong>Redacted Log:</strong> {selectedRun.error_message}
                </div>
              )}
            </div>
          </div>,
          document.body
        )}
    </section>
  );
}
