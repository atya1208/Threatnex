import { useCallback, useEffect, useRef, useState } from "react";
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

function statusBadgeClass(status: FeedFetchRun["status"]): string {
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

  const [items, setItems] = useState<IntelligenceItem[]>([]);
  const [runs, setRuns] = useState<FeedFetchRun[]>([]);
  const [sources, setSources] = useState<SourceSummary[]>([]);
  const [sourceFilter, setSourceFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [runStatusFilter, setRunStatusFilter] = useState("");
  const [selectedItem, setSelectedItem] = useState<IntelligenceItem | null>(null);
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
        globalThis.fetch(`${apiBaseUrl}/sources`, {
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
  }, [currentUser, sourceFilter]);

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
  const visibleItems = items.filter((item) => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      (item.summary ?? "").toLowerCase().includes(q) ||
      item.source_name_snapshot.toLowerCase().includes(q)
    );
  });
  const visibleRuns = runs.filter((r) => !runStatusFilter || r.status === runStatusFilter);

  return (
    <section className="status-card" aria-labelledby="feeds-heading">
      <div className="status-header">
        <div>
          <h2 id="feeds-heading" className="panel-title">
            Threat Feed Ingestion (M12)
          </h2>
          <p className="panel-subtitle">
            SSRF-guarded RSS, Atom, and JSON feed ingestion with plain-text sanitization,
            SHA-256 deduplication, provenance snapshots, and source_claim labeling.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManageOrg && (
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleFetchEnabled()}
                disabled={fetching}
              >
                {fetching ? "Fetching..." : "Fetch Enabled"}
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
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
          <div
            className="filter-row"
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "0.6rem",
              alignItems: "flex-end",
              padding: "0.75rem",
              borderRadius: "var(--radius-md)",
              background: "var(--bg-surface-alt)",
              border: "1px solid var(--border-subtle)",
              backdropFilter: "var(--glass-blur)",
            }}
          >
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
            {canManageOrg && selectedSourceObj && (
              <button
                type="button"
                className="action-btn action-btn-secondary"
                disabled={fetching || !canTriggerFetch(selectedSourceObj)}
                onClick={() => void handleFetchSingle(selectedSourceObj)}
              >
                Fetch Selected Source
              </button>
            )}
          </div>

          <div className="sub-card" style={{ backdropFilter: "var(--glass-blur)" }}>
            <div className="sub-card-header">
              <h3 className="sub-card-title">
                Ingested Intelligence Items ({visibleItems.length})
              </h3>
            </div>
            {loading && visibleItems.length === 0 ? (
              <p className="muted-line">Loading intelligence items...</p>
            ) : visibleItems.length === 0 ? (
              <p className="muted-line">No intelligence items collected yet.</p>
            ) : (
              <div className="table-scroll" style={{ maxHeight: "460px" }}>
                <table className="schema-table" style={{ fontSize: "12.5px" }}>
                  <thead style={{ position: "sticky", top: 0, zIndex: 1 }}>
                    <tr>
                      <th>Published / Collected</th>
                      <th>Source</th>
                      <th>Title &amp; Summary</th>
                      <th>Label</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleItems.map((item) => {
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
                            <div>Published: {item.published_at ?? "Not provided"}</div>
                            <div className="muted-line" style={{ fontSize: "11px" }}>
                              {item.collected_at}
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

          {selectedItem && (
            <aside
              className="sub-card"
              aria-label="Selected intelligence item detail"
              style={{
                borderColor: "var(--accent-border)",
                backdropFilter: "var(--glass-blur)",
              }}
            >
              <div className="sub-card-header">
                <h3 className="sub-card-title">{selectedItem.title}</h3>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  onClick={() => setSelectedItem(null)}
                >
                  Close
                </button>
              </div>
              {selectedItem.summary && <p className="revision-desc">{selectedItem.summary}</p>}
              <div className="revision-meta" style={{ fontFamily: "var(--font-mono)" }}>
                Source: {selectedItem.source_name_snapshot} · Hash:{" "}
                {selectedItem.content_hash.slice(0, 16)}… · Published:{" "}
                {selectedItem.published_at ?? "Not provided"}
              </div>
            </aside>
          )}

          <div className="sub-card" style={{ backdropFilter: "var(--glass-blur)" }}>
            <h3 className="sub-card-title">Fetch Runs &amp; Source Health</h3>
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
                      <th>Error (Redacted)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleRuns.map((run) => (
                      <tr key={run.id}>
                        <td>{sourceNameById.get(run.source_id) ?? run.source_id}</td>
                        <td>
                          <span className={statusBadgeClass(run.status)}>{run.status}</span>
                        </td>
                        <td style={{ fontFamily: "var(--font-mono)" }}>{run.http_status ?? "—"}</td>
                        <td style={{ fontFamily: "var(--font-mono)" }}>
                          {run.items_fetched} / {run.items_created} / {run.items_skipped}
                        </td>
                        <td style={{ fontFamily: "var(--font-mono)" }}>{run.duration_ms} ms</td>
                        <td>{run.error_message ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
