import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type ProcessingStatus = "pending" | "processed" | "failed";

interface ExtractedIOCs {
  ipv4: string[];
  domains: string[];
  urls: string[];
  hashes: string[];
  emails: string[];
}

interface ProcessingItem {
  id: string;
  organization_id: string | null;
  scope: "org" | "shared";
  source_name_snapshot: string;
  canonical_url: string;
  original_title: string;
  published_at: string | null;
  collected_at: string;
  content_hash: string;
  epistemic_label: string;
  normalized_title: string | null;
  cleaned_text: string | null;
  normalized_fingerprint: string | null;
  extracted_iocs: ExtractedIOCs;
  cve_ids: string[];
  mitre_techniques: string[];
  word_count: number;
  processing_status: ProcessingStatus;
  processor_version: string | null;
  processed_at: string | null;
}

interface ProcessingRun {
  id: string;
  mode: "pending" | "reprocess_all" | "single_item";
  status: "ok" | "partial" | "error";
  items_scanned: number;
  items_processed: number;
  items_failed: number;
  duration_ms: number;
  error_message: string | null;
  started_at: string;
}

interface PreviewResult {
  processor_version: string;
  normalized_title: string;
  cleaned_text: string;
  word_count: number;
  normalized_fingerprint: string;
  extracted_iocs: ExtractedIOCs;
  cve_ids: string[];
  mitre_techniques: string[];
}

interface ProcessingViewProps {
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
  return `Processing request failed (HTTP ${status}).`;
}

function renderIocBadges(iocs: ExtractedIOCs) {
  const groups: Array<{ label: string; values: string[] }> = [
    { label: "IPv4", values: iocs.ipv4 },
    { label: "Domain", values: iocs.domains },
    { label: "URL", values: iocs.urls },
    { label: "Hash", values: iocs.hashes },
    { label: "Email", values: iocs.emails },
  ];
  const any = groups.some((g) => g.values.length > 0);
  if (!any) {
    return <span className="revision-meta">No candidate IOCs extracted.</span>;
  }
  return (
    <div className="flag-row">
      {groups.map((g) =>
        g.values.map((val) => (
          <span key={`${g.label}-${val}`} className="tiny-pill tiny-pill-muted">
            {g.label}: {g.label === "Hash" ? val : defangIndicator(val)}
          </span>
        ))
      )}
    </div>
  );
}

export function ProcessingView({ currentUser, csrfToken }: ProcessingViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<ProcessingItem[]>([]);
  const [runs, setRuns] = useState<ProcessingRun[]>([]);
  const [statusCounts, setStatusCounts] = useState({ processed: 0, pending: 0, failed: 0 });
  const [statusFilter, setStatusFilter] = useState<"" | ProcessingStatus>("");

  const [previewTitle, setPreviewTitle] = useState("");
  const [previewText, setPreviewText] = useState("");
  const [previewResult, setPreviewResult] = useState<PreviewResult | null>(null);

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
      setItems([]);
      setRuns([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const q = statusFilter ? `?processing_status=${statusFilter}` : "";
      const [itemsResp, runsResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/processing/items${q}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
        globalThis.fetch(`${apiBaseUrl}/processing/runs`, {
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
      const itemsJson = (await itemsResp.json()) as {
        items: ProcessingItem[];
        status_counts: { processed: number; pending: number; failed: number };
      };
      const runsJson = (await runsResp.json()) as { items: ProcessingRun[] };
      if (!isMountedRef.current) return;
      setItems(itemsJson.items);
      setStatusCounts(itemsJson.status_counts);
      setRuns(runsJson.items);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Processing request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load content processing status."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, statusFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleRunBatch = async (reprocessAll: boolean) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run processing.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/processing/run`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ reprocess_all: reprocessAll }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const run = body as ProcessingRun;
      if (!isMountedRef.current) return;
      setNotice(
        `Processing run (${run.mode}): ${run.status} — ${run.items_processed}/${run.items_scanned} processed, ${run.items_failed} failed.`
      );
      await loadData();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Processing run failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handlePreview = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run preview.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/processing/preview`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ title: previewTitle, text: previewText }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setPreviewResult(body as PreviewResult);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Preview extraction failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section
      className="status-card"
      aria-labelledby="processing-heading"
      style={{ maxWidth: "1400px", margin: "0 auto", width: "100%" }}
    >
      <div className="status-header">
        <div>
          <h2 id="processing-heading" className="panel-title">
            Content Processing Engine
          </h2>
          <p className="panel-subtitle">
            Deterministic Unicode/HTML cleanup, normalized SHA-256 fingerprinting, and defanged
            candidate IOC/CVE/ATT&amp;CK extraction. Original provenance remains immutable.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManage && (
              <>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleRunBatch(false)}
                  disabled={busy}
                >
                  Process Pending
                </button>
                <button
                  type="button"
                  className="action-btn action-btn-secondary"
                  onClick={() => void handleRunBatch(true)}
                  disabled={busy}
                >
                  Reprocess All
                </button>
              </>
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

      {!currentUser && <p className="muted-line">Sign in to inspect content processing status.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Processing Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Processing status counts">
            <div className="meta-item">
              <dt>Processed</dt>
              <dd>{statusCounts.processed}</dd>
            </div>
            <div className="meta-item">
              <dt>Pending</dt>
              <dd>{statusCounts.pending}</dd>
            </div>
            <div className="meta-item">
              <dt>Failed</dt>
              <dd>{statusCounts.failed}</dd>
            </div>
          </div>

          <form className="sub-card auth-form" onSubmit={(e) => void handlePreview(e)}>
            <h3 className="sub-card-title">Dry-Run Content Normalizer &amp; Metadata Extractor</h3>
            <label className="form-field">
              <span>Sample Title</span>
              <input
                type="text"
                className="filter-input"
                value={previewTitle}
                onChange={(e) => setPreviewTitle(e.target.value)}
                placeholder="Advisory: Cobalt Strike beacon using T1059.001"
                maxLength={500}
              />
            </label>
            <label className="form-field">
              <span>Sample Text (max 20,000 chars; no DB writes)</span>
              <textarea
                className="filter-input"
                rows={4}
                value={previewText}
                onChange={(e) => setPreviewText(e.target.value)}
                placeholder="Observed hxxps://evil[.]example[.]org/payload and 198[.]51[.]100[.]12 for CVE-2026-1234..."
                maxLength={20000}
                required
              />
            </label>
            <div className="action-row">
              <button type="submit" className="action-btn" disabled={busy}>
                Run Dry-Run Preview
              </button>
            </div>

            {previewResult && (
              <div className="revision-item">
                <div className="revision-top">
                  <span className="tiny-pill">{previewResult.processor_version}</span>
                  <span className="tiny-pill tiny-pill-muted">
                    {previewResult.word_count} words
                  </span>
                </div>
                <div className="revision-meta">
                  Fingerprint: <code>{previewResult.normalized_fingerprint}</code>
                </div>
                <div className="revision-desc">
                  <strong>Cleaned Text:</strong> {previewResult.cleaned_text || "—"}
                </div>
                <div className="flag-row">
                  {previewResult.cve_ids.map((c) => (
                    <span key={c} className="tiny-pill">
                      {c}
                    </span>
                  ))}
                  {previewResult.mitre_techniques.map((t) => (
                    <span key={t} className="epistemic-badge epistemic-assessment">
                      {t}
                    </span>
                  ))}
                </div>
                {renderIocBadges(previewResult.extracted_iocs)}
              </div>
            )}
          </form>

          <div className="sub-card">
            <div className="sub-card-header">
              <h3 className="sub-card-title">Processed Items (Provenance vs Candidate Metadata)</h3>
              <select
                aria-label="Processing status filter"
                className="filter-input compact-select"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "" | ProcessingStatus)}
              >
                <option value="">All statuses</option>
                <option value="processed">processed</option>
                <option value="pending">pending</option>
                <option value="failed">failed</option>
              </select>
            </div>

            {items.length === 0 ? (
              <p className="muted-line">No intelligence items match the selected processing filter.</p>
            ) : (
              <ul className="revision-list">
                {items.map((item) => {
                  const href = safeExternalUrl(item.canonical_url);
                  return (
                    <li key={item.id} className="revision-item">
                      <div className="revision-top">
                        <span className="tiny-pill">{item.processing_status}</span>
                        <span className="epistemic-badge epistemic-claim">
                          {item.epistemic_label}
                        </span>
                        {item.processor_version && (
                          <span className="tiny-pill tiny-pill-muted">
                            {item.processor_version} · {item.word_count}w
                          </span>
                        )}
                      </div>
                      <div className="summary-split">
                        <div>
                          <div className="masked-label">Original Provenance</div>
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="mono-strong"
                            >
                              {item.original_title}
                            </a>
                          ) : (
                            <span className="mono-strong">{item.original_title}</span>
                          )}
                          <div className="revision-meta">
                            Source: {item.source_name_snapshot} · Published:{" "}
                            {item.published_at ?? "Not provided"} · Collected: {item.collected_at}
                          </div>
                        </div>
                        <div>
                          <div className="masked-label">
                            Extracted Candidate Metadata (defanged, non-clickable)
                          </div>
                          <div className="flag-row">
                            {item.cve_ids.map((c) => (
                              <span key={c} className="tiny-pill">
                                {c}
                              </span>
                            ))}
                            {item.mitre_techniques.map((t) => (
                              <span key={t} className="epistemic-badge epistemic-assessment">
                                {t}
                              </span>
                            ))}
                          </div>
                          {renderIocBadges(item.extracted_iocs)}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Recent Processing Runs</h3>
            {runs.length === 0 ? (
              <p className="muted-line">No batch processing runs recorded yet.</p>
            ) : (
              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th>Mode</th>
                      <th>Status</th>
                      <th>Scanned / Processed / Failed</th>
                      <th>Duration</th>
                      <th>Started</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td>{run.mode}</td>
                        <td>
                          <span className="tiny-pill">{run.status}</span>
                        </td>
                        <td>
                          {run.items_scanned} / {run.items_processed} / {run.items_failed}
                        </td>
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
