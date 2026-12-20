import { useCallback, useEffect, useRef, useState } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type RelationType =
  | "exact_duplicate"
  | "near_duplicate"
  | "shared_ioc"
  | "shared_cve"
  | "shared_mitre";
type ReviewStatus = "auto_detected" | "confirmed" | "dismissed";

interface CorrelatedItemSummary {
  id: string;
  organization_id: string | null;
  scope: "org" | "shared";
  source_name_snapshot: string;
  canonical_url: string;
  title: string;
  published_at: string | null;
  collected_at: string;
  epistemic_label: string;
}

interface MatchReasons {
  fingerprint_match?: boolean;
  content_hash_match?: boolean;
  title_jaccard?: number;
  content_jaccard?: number;
  shared_cves?: string[];
  shared_mitre?: string[];
  shared_iocs?: {
    ipv4?: string[];
    domains?: string[];
    urls?: string[];
    hashes?: string[];
    emails?: string[];
  };
}

interface CorrelationLink {
  id: string;
  organization_id: string | null;
  scope: "org" | "shared";
  left_item: CorrelatedItemSummary;
  right_item: CorrelatedItemSummary;
  relation_type: RelationType;
  similarity_score: number;
  match_reasons: MatchReasons;
  review_status: ReviewStatus;
  epistemic_label: string;
  detector_version: string;
  reviewed_by_user_id: string | null;
  reviewed_at: string | null;
  created_at: string;
}

interface CorrelationRun {
  id: string;
  scope: "org" | "all";
  status: "ok" | "error";
  items_compared: number;
  links_created: number;
  links_updated: number;
  exact_duplicates_found: number;
  duration_ms: number;
  error_message: string | null;
  started_at: string;
}

interface CorrelationViewProps {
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

function defangIndicator(raw: string): string {
  return raw
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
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
  return `Correlation request failed (HTTP ${status}).`;
}

function renderItemProvenance(item: CorrelatedItemSummary, sideLabel: string) {
  const href = safeExternalUrl(item.canonical_url);
  return (
    <div>
      <div className="masked-label">
        {sideLabel} ({item.scope})
      </div>
      {href ? (
        <a href={href} target="_blank" rel="noopener noreferrer" className="mono-strong">
          {item.title}
        </a>
      ) : (
        <span className="mono-strong">{item.title}</span>
      )}
      <div className="revision-meta">
        Source: {item.source_name_snapshot} · Published: {item.published_at ?? "Not provided"} ·
        Collected: {item.collected_at}
      </div>
    </div>
  );
}

function renderMatchReasons(reasons: MatchReasons) {
  const sharedIocs = reasons.shared_iocs ?? {};
  const iocGroups: Array<{ label: string; values: string[] }> = [
    { label: "IPv4", values: sharedIocs.ipv4 ?? [] },
    { label: "Domain", values: sharedIocs.domains ?? [] },
    { label: "URL", values: sharedIocs.urls ?? [] },
    { label: "Hash", values: sharedIocs.hashes ?? [] },
    { label: "Email", values: sharedIocs.emails ?? [] },
  ];

  return (
    <div className="flag-row">
      {reasons.fingerprint_match && <span className="tiny-pill">Normalized fingerprint match</span>}
      {reasons.content_hash_match && <span className="tiny-pill">Content SHA-256 match</span>}
      {typeof reasons.title_jaccard === "number" && reasons.title_jaccard > 0 && (
        <span className="tiny-pill tiny-pill-muted">
          Title Jaccard: {(reasons.title_jaccard * 100).toFixed(0)}%
        </span>
      )}
      {typeof reasons.content_jaccard === "number" && reasons.content_jaccard > 0 && (
        <span className="tiny-pill tiny-pill-muted">
          Content Jaccard: {(reasons.content_jaccard * 100).toFixed(0)}%
        </span>
      )}
      {(reasons.shared_cves ?? []).map((cve) => (
        <span key={cve} className="tiny-pill">
          {cve}
        </span>
      ))}
      {(reasons.shared_mitre ?? []).map((tech) => (
        <span key={tech} className="epistemic-badge epistemic-assessment">
          {tech}
        </span>
      ))}
      {iocGroups.map((g) =>
        g.values.map((val) => (
          <span key={`${g.label}-${val}`} className="tiny-pill tiny-pill-muted">
            Shared {g.label}: {g.label === "Hash" ? val : defangIndicator(val)}
          </span>
        ))
      )}
    </div>
  );
}

export function CorrelationView({ currentUser, csrfToken }: CorrelationViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [links, setLinks] = useState<CorrelationLink[]>([]);
  const [runs, setRuns] = useState<CorrelationRun[]>([]);
  const [summaryCounts, setSummaryCounts] = useState({
    total: 0,
    duplicates: 0,
    shared_ioc_cve: 0,
    shared_mitre: 0,
    confirmed: 0,
    dismissed: 0,
  });

  const [relationFilter, setRelationFilter] = useState<"" | RelationType>("");
  const [reviewFilter, setReviewFilter] = useState<"" | ReviewStatus>("");
  const [minScore, setMinScore] = useState("0");
  const [runScope, setRunScope] = useState<"org" | "all">("org");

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

  const loadData = useCallback(async () => {
    if (!currentUser) {
      setLinks([]);
      setRuns([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const params = new URLSearchParams();
      if (relationFilter) params.set("relation_type", relationFilter);
      if (reviewFilter) params.set("review_status", reviewFilter);
      if (Number(minScore) > 0) params.set("min_score", minScore);
      const q = params.toString() ? `?${params.toString()}` : "";

      const [linksResp, runsResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/correlations${q}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
        globalThis.fetch(`${apiBaseUrl}/correlations/runs`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
      ]);
      if (!linksResp.ok) {
        const b = await linksResp.json().catch(() => null);
        throw new Error(extractApiError(b, linksResp.status));
      }
      if (!runsResp.ok) {
        const b = await runsResp.json().catch(() => null);
        throw new Error(extractApiError(b, runsResp.status));
      }
      const linksJson = (await linksResp.json()) as {
        items: CorrelationLink[];
        summary_counts: typeof summaryCounts;
      };
      const runsJson = (await runsResp.json()) as { items: CorrelationRun[] };
      if (!isMountedRef.current) return;
      setLinks(linksJson.items);
      setSummaryCounts(linksJson.summary_counts);
      setRuns(runsJson.items);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Correlation request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load correlation links."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, relationFilter, reviewFilter, minScore]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleRunCorrelation = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run correlation.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/correlations/run`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ scope: isAdmin ? runScope : "org", max_items: 250 }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const run = body as CorrelationRun;
      if (!isMountedRef.current) return;
      setNotice(
        `Correlation run (${run.scope}): ${run.status} — ${run.items_compared} compared, ${run.links_created} created, ${run.links_updated} updated, ${run.exact_duplicates_found} exact duplicates.`
      );
      await loadData();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Correlation run failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleReview = async (id: string, nextStatus: "confirmed" | "dismissed") => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to review links.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/correlations/${id}/review`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ review_status: nextStatus }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      await loadData();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Review update failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="correlation-heading">
      <div className="status-header">
        <div>
          <h2 id="correlation-heading" className="panel-title">
            Deduplication &amp; Correlation (M17)
          </h2>
          <p className="panel-subtitle">
            Transparent, deterministic links between duplicate and related intelligence items.
            Source provenance is never deleted or overwritten.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManage && isAdmin && (
              <select
                aria-label="Correlation run scope"
                className="filter-input compact-select"
                value={runScope}
                onChange={(e) => setRunScope(e.target.value as "org" | "all")}
              >
                <option value="org">Org scope</option>
                <option value="all">All visible (shared + org)</option>
              </select>
            )}
            {canManage && (
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleRunCorrelation()}
                disabled={busy}
              >
                Run Deduplication &amp; Correlation
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadData()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to inspect deduplication and correlation links.</p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Correlation Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Correlation summary counts">
            <div className="meta-item">
              <dt>Total Links</dt>
              <dd>{summaryCounts.total}</dd>
            </div>
            <div className="meta-item">
              <dt>Duplicates</dt>
              <dd>{summaryCounts.duplicates}</dd>
            </div>
            <div className="meta-item">
              <dt>Shared IOC / CVE</dt>
              <dd>{summaryCounts.shared_ioc_cve}</dd>
            </div>
            <div className="meta-item">
              <dt>Confirmed</dt>
              <dd>{summaryCounts.confirmed}</dd>
            </div>
            <div className="meta-item">
              <dt>Dismissed</dt>
              <dd>{summaryCounts.dismissed}</dd>
            </div>
          </div>

          <div className="sub-card">
            <div className="sub-card-header">
              <h3 className="sub-card-title">Correlated Intelligence Pairs</h3>
              <div className="action-row">
                <select
                  aria-label="Relation type filter"
                  className="filter-input compact-select"
                  value={relationFilter}
                  onChange={(e) => setRelationFilter(e.target.value as "" | RelationType)}
                >
                  <option value="">All relations</option>
                  <option value="exact_duplicate">exact_duplicate</option>
                  <option value="near_duplicate">near_duplicate</option>
                  <option value="shared_ioc">shared_ioc</option>
                  <option value="shared_cve">shared_cve</option>
                  <option value="shared_mitre">shared_mitre</option>
                </select>
                <select
                  aria-label="Review status filter"
                  className="filter-input compact-select"
                  value={reviewFilter}
                  onChange={(e) => setReviewFilter(e.target.value as "" | ReviewStatus)}
                >
                  <option value="">All review states</option>
                  <option value="auto_detected">auto_detected</option>
                  <option value="confirmed">confirmed</option>
                  <option value="dismissed">dismissed</option>
                </select>
                <select
                  aria-label="Minimum similarity score"
                  className="filter-input compact-select"
                  value={minScore}
                  onChange={(e) => setMinScore(e.target.value)}
                >
                  <option value="0">Any score</option>
                  <option value="0.5">50%+</option>
                  <option value="0.65">65%+</option>
                  <option value="0.8">80%+</option>
                  <option value="1">100% exact</option>
                </select>
              </div>
            </div>

            {links.length === 0 ? (
              <p className="muted-line">No correlation links match the selected filters.</p>
            ) : (
              <ul className="revision-list">
                {links.map((link) => {
                  const canReviewLink =
                    canManage && (link.scope === "org" || isAdmin);
                  return (
                    <li key={link.id} className="revision-item">
                      <div className="revision-top">
                        <span className="tiny-pill">{link.relation_type}</span>
                        <span className="tiny-pill tiny-pill-muted">
                          {(link.similarity_score * 100).toFixed(0)}% match
                        </span>
                        <span
                          className={`epistemic-badge ${
                            link.epistemic_label === "analyst_assessment"
                              ? "epistemic-assessment"
                              : "epistemic-claim"
                          }`}
                        >
                          {link.epistemic_label}
                        </span>
                        <span className="tiny-pill tiny-pill-muted">{link.review_status}</span>
                        <span className="revision-meta">{link.detector_version}</span>
                      </div>

                      <div className="summary-split">
                        {renderItemProvenance(link.left_item, "Left Item")}
                        {renderItemProvenance(link.right_item, "Right Item")}
                      </div>

                      {renderMatchReasons(link.match_reasons)}

                      {canReviewLink && (
                        <div className="action-row">
                          <button
                            type="button"
                            className="action-btn"
                            disabled={busy || link.review_status === "confirmed"}
                            onClick={() => void handleReview(link.id, "confirmed")}
                          >
                            Confirm
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            disabled={busy || link.review_status === "dismissed"}
                            onClick={() => void handleReview(link.id, "dismissed")}
                          >
                            Dismiss
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Recent Correlation Runs</h3>
            {runs.length === 0 ? (
              <p className="muted-line">No correlation runs recorded yet.</p>
            ) : (
              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th>Scope</th>
                      <th>Status</th>
                      <th>Compared</th>
                      <th>Created / Updated</th>
                      <th>Exact Dupes</th>
                      <th>Duration</th>
                      <th>Started</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td>{run.scope}</td>
                        <td>
                          <span className="tiny-pill">{run.status}</span>
                        </td>
                        <td>{run.items_compared}</td>
                        <td>
                          {run.links_created} / {run.links_updated}
                        </td>
                        <td>{run.exact_duplicates_found}</td>
                        <td>{run.duration_ms} ms</td>
                        <td>{run.started_at}</td>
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
