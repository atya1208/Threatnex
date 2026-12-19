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
          <div className="filter-row">
            <label className="form-field">
              <span>Filter by Source</span>
              <select
                className="filter-input"
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value)}
              >
                <option value="">All visible sources</option>
                {sources.map((src) => (
                  <option key={src.id} value={src.id}>
                    {src.name}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Ingested Intelligence Items</h3>
            {loading && items.length === 0 ? (
              <p className="muted-line">Loading intelligence items...</p>
            ) : items.length === 0 ? (
              <p className="muted-line">No intelligence items collected yet.</p>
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
                        <span className="epistemic-badge epistemic-claim">
                          {item.epistemic_label}
                        </span>
                      </div>
                      {item.summary && <p className="revision-desc">{item.summary}</p>}
                      <div className="revision-meta">
                        Source: {item.source_name_snapshot} · Published:{" "}
                        {item.published_at ?? "Not provided"} · Collected: {item.collected_at}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {canManageOrg && sources.length > 0 && (
            <div className="sub-card">
              <h3 className="sub-card-title">Trigger Single Source Fetch</h3>
              <div className="action-row">
                {sources.map((src) => (
                  <button
                    key={src.id}
                    type="button"
                    className="action-btn action-btn-secondary"
                    disabled={fetching || !canTriggerFetch(src)}
                    onClick={() => void handleFetchSingle(src)}
                  >
                    Fetch {src.name}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Fetch Runs &amp; Source Health</h3>
            {runs.length === 0 ? (
              <p className="muted-line">No fetch runs recorded yet.</p>
            ) : (
              <div className="table-scroll">
                <table className="schema-table">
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
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td>{sourceNameById.get(run.source_id) ?? run.source_id}</td>
                        <td>
                          <span className={statusBadgeClass(run.status)}>{run.status}</span>
                        </td>
                        <td>{run.http_status ?? "—"}</td>
                        <td>
                          {run.items_fetched} / {run.items_created} / {run.items_skipped}
                        </td>
                        <td>{run.duration_ms} ms</td>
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
