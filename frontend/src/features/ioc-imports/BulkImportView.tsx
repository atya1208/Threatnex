import { useCallback, useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type InputFormat = "txt" | "csv";
type DuplicatePolicy = "skip" | "merge_sighting";
type ImportItemStatus = "pending" | "created" | "merged" | "duplicate" | "invalid" | "failed";
type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type Classification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type EpistemicLabel = "observed_fact" | "source_claim" | "analyst_assessment" | "hypothesis";

interface PreviewRow {
  row_number: number;
  raw_value: string;
  detected_ioc_type: string | null;
  normalized_value: string | null;
  defanged_value: string | null;
  item_status: ImportItemStatus;
  error_message: string | null;
}

interface PreviewSummary {
  total_rows: number;
  would_create: number;
  would_merge: number;
  duplicates: number;
  invalid: number;
}

interface ImportBatchSummary {
  id: string;
  source_name: string;
  input_format: InputFormat;
  filename: string | null;
  on_duplicate: DuplicatePolicy;
  status: string;
  total_rows: number;
  created_count: number;
  merged_count: number;
  duplicate_count: number;
  invalid_count: number;
  failed_count: number;
  pending_count: number;
  duration_ms: number;
  started_at: string;
}

interface ImportItemRow {
  id: string;
  row_number: number;
  raw_value: string;
  detected_ioc_type: string | null;
  normalized_value: string | null;
  defanged_value: string | null;
  item_status: ImportItemStatus;
  error_message: string | null;
  ioc_id: string | null;
}

interface BulkImportViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const MAX_CLIENT_BYTES = 512 * 1024;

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
  return `Bulk import request failed (HTTP ${status}).`;
}

export function BulkImportView({ currentUser, csrfToken }: BulkImportViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [inputFormat, setInputFormat] = useState<InputFormat>("txt");
  const [content, setContent] = useState("");
  const [filename, setFilename] = useState<string | null>(null);
  const [sourceName, setSourceName] = useState("");
  const [sourceReferenceUrl, setSourceReferenceUrl] = useState("");
  const [onDuplicate, setOnDuplicate] = useState<DuplicatePolicy>("skip");
  const [defaultSeverity, setDefaultSeverity] = useState<Severity>("unknown");
  const [defaultConfidence, setDefaultConfidence] = useState("50");
  const [defaultClassification, setDefaultClassification] = useState<Classification>("tlp_amber");
  const [defaultEpistemic, setDefaultEpistemic] = useState<EpistemicLabel>("source_claim");
  const [defaultTags, setDefaultTags] = useState("");

  const [previewSummary, setPreviewSummary] = useState<PreviewSummary | null>(null);
  const [previewRows, setPreviewRows] = useState<PreviewRow[]>([]);

  const [batches, setBatches] = useState<ImportBatchSummary[]>([]);
  const [selectedBatch, setSelectedBatch] = useState<ImportBatchSummary | null>(null);
  const [batchItems, setBatchItems] = useState<ImportItemRow[]>([]);
  const [statusFilter, setStatusFilter] = useState<"" | ImportItemStatus>("");

  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadBatches = useCallback(async () => {
    if (!currentUser) {
      setBatches([]);
      return;
    }
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-imports/batches`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
      });
      if (!resp.ok) return;
      const json = (await resp.json()) as { items: ImportBatchSummary[] };
      if (!isMountedRef.current) return;
      setBatches(json.items);
    } catch {
      // Non-fatal on initial load
    }
  }, [currentUser]);

  const loadBatchDetail = useCallback(
    async (batchId: string, itemStatus: "" | ImportItemStatus = "") => {
      const { apiBaseUrl } = getFrontendEnv();
      const q = itemStatus ? `?item_status=${itemStatus}` : "";
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-imports/batches/${batchId}${q}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
        const data = body as { batch: ImportBatchSummary; items: ImportItemRow[] };
        if (!isMountedRef.current) return;
        setSelectedBatch(data.batch);
        setBatchItems(data.items);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(err instanceof Error ? err.message : "Failed to load batch detail.");
      }
    },
    []
  );

  useEffect(() => {
    void loadBatches();
  }, [loadBatches]);

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_CLIENT_BYTES) {
      setErrorMessage(`File exceeds 512 KiB limit (${file.size} bytes).`);
      return;
    }
    try {
      const text = await file.text();
      setContent(text);
      setFilename(file.name);
      if (file.name.toLowerCase().endsWith(".csv")) {
        setInputFormat("csv");
      } else {
        setInputFormat("txt");
      }
      setErrorMessage(null);
      setNotice(`Loaded ${file.name} (${file.size} bytes).`);
    } catch {
      setErrorMessage("Unable to read selected file.");
    }
  };

  const buildPayload = () => ({
    input_format: inputFormat,
    content,
    filename,
    source_name: sourceName,
    source_reference_url: sourceReferenceUrl.trim() || null,
    on_duplicate: onDuplicate,
    default_severity: defaultSeverity,
    default_confidence: Number(defaultConfidence),
    default_classification: defaultClassification,
    default_epistemic_label: defaultEpistemic,
    default_tags: defaultTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean),
  });

  const handlePreview = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to validate preview.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-imports/preview`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(buildPayload()),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { summary: PreviewSummary; rows: PreviewRow[] };
      if (!isMountedRef.current) return;
      setPreviewSummary(data.summary);
      setPreviewRows(data.rows);
      setNotice(`Preview validated ${data.summary.total_rows} row(s). Zero database writes.`);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Preview validation failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleRunImport = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run bulk import.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-imports/batches`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(buildPayload()),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { batch: ImportBatchSummary; items: ImportItemRow[] };
      if (!isMountedRef.current) return;
      setSelectedBatch(data.batch);
      setBatchItems(data.items);
      setStatusFilter("");
      setNotice(
        `Batch ${data.batch.status}: ${data.batch.created_count} created, ${data.batch.merged_count} merged, ${data.batch.duplicate_count} duplicate, ${data.batch.invalid_count} invalid.`
      );
      await loadBatches();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Bulk import failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleExportBatch = async () => {
    if (!selectedBatch) return;
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/ioc-imports/batches/${selectedBatch.id}/export`,
        { method: "GET", credentials: "include" }
      );
      if (!resp.ok) throw new Error(`Batch CSV export failed (HTTP ${resp.status}).`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `threatnex-ioc-import-${selectedBatch.id}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      setNotice("Exported batch results CSV cleanly.");
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : "Export failed.");
    }
  };

  const activeItems: Array<ImportItemRow | PreviewRow> = selectedBatch ? batchItems : previewRows;

  return (
    <section className="status-card" aria-labelledby="bulk-import-heading">
      <div className="status-header">
        <div>
          <h2 id="bulk-import-heading" className="panel-title">
            Bulk IOC Import (M20)
          </h2>
          <p className="panel-subtitle">
            Client-side TXT/CSV reader (max 512 KiB, max 500 indicator rows) with dry-run
            validation, deterministic type inference, duplicate handling, and defanged results.
          </p>
        </div>
        {currentUser && (
          <span className="tiny-pill tiny-pill-muted">500-row limit · 512 KiB cap</span>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to import or inspect bulk IOC batches.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Import Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="sub-card auth-form">
            <div className="filter-row">
              <label className="form-field">
                <span>Input Format</span>
                <select
                  className="filter-input"
                  value={inputFormat}
                  onChange={(e) => setInputFormat(e.target.value as InputFormat)}
                >
                  <option value="txt">TXT (one IOC or type,value per line)</option>
                  <option value="csv">CSV (requires value header)</option>
                </select>
              </label>
              <label className="form-field">
                <span>Upload Local .txt / .csv File</span>
                <input
                  type="file"
                  accept=".txt,.csv,text/plain,text/csv"
                  className="filter-input"
                  onChange={(e) => void handleFileChange(e)}
                />
              </label>
              <label className="form-field">
                <span>Source Name</span>
                <input
                  type="text"
                  className="filter-input"
                  value={sourceName}
                  onChange={(e) => setSourceName(e.target.value)}
                  placeholder="CERT-In Bulk Feed / SOC"
                  required
                />
              </label>
              <label className="form-field">
                <span>Source Reference URL (optional)</span>
                <input
                  type="url"
                  className="filter-input"
                  value={sourceReferenceUrl}
                  onChange={(e) => setSourceReferenceUrl(e.target.value)}
                  placeholder="https://advisory.example.org/list"
                />
              </label>
            </div>

            <div className="filter-row">
              <label className="form-field">
                <span>On Duplicate</span>
                <select
                  className="filter-input"
                  value={onDuplicate}
                  onChange={(e) => setOnDuplicate(e.target.value as DuplicatePolicy)}
                >
                  <option value="skip">Skip</option>
                  <option value="merge_sighting">Merge Sighting</option>
                </select>
              </label>
              <label className="form-field">
                <span>Default Severity</span>
                <select
                  className="filter-input"
                  value={defaultSeverity}
                  onChange={(e) => setDefaultSeverity(e.target.value as Severity)}
                >
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                  <option value="info">info</option>
                  <option value="unknown">unknown</option>
                </select>
              </label>
              <label className="form-field">
                <span>Default Confidence</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  className="filter-input"
                  value={defaultConfidence}
                  onChange={(e) => setDefaultConfidence(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>Default TLP</span>
                <select
                  className="filter-input"
                  value={defaultClassification}
                  onChange={(e) => setDefaultClassification(e.target.value as Classification)}
                >
                  <option value="tlp_clear">tlp_clear</option>
                  <option value="tlp_green">tlp_green</option>
                  <option value="tlp_amber">tlp_amber</option>
                  <option value="tlp_amber_strict">tlp_amber_strict</option>
                  <option value="tlp_red">tlp_red</option>
                  <option value="unclassified">unclassified</option>
                </select>
              </label>
              <label className="form-field">
                <span>Epistemic Label</span>
                <select
                  className="filter-input"
                  value={defaultEpistemic}
                  onChange={(e) => setDefaultEpistemic(e.target.value as EpistemicLabel)}
                >
                  <option value="source_claim">source_claim</option>
                  <option value="observed_fact">observed_fact</option>
                  <option value="analyst_assessment">analyst_assessment</option>
                  <option value="hypothesis">hypothesis</option>
                </select>
              </label>
              <label className="form-field">
                <span>Default Tags</span>
                <input
                  type="text"
                  className="filter-input"
                  value={defaultTags}
                  onChange={(e) => setDefaultTags(e.target.value)}
                  placeholder="bulk, hunting"
                />
              </label>
            </div>

            <label className="form-field">
              <span>Payload Content (TXT or CSV, max 500 rows)</span>
              <textarea
                className="filter-input"
                rows={5}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={
                  inputFormat === "txt"
                    ? "# comment\n198[.]51[.]100[.]12\nhxxps://bad[.]example[.]org/x"
                    : "value,ioc_type,severity,tags\n198[.]51[.]100[.]12,ipv4,high,c2;botnet"
                }
              />
            </label>

            <div className="action-row">
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => void handlePreview()}
                disabled={busy || !content.trim() || !sourceName.trim()}
              >
                Validate Preview
              </button>
              {canManage && (
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleRunImport()}
                  disabled={busy || !content.trim() || !sourceName.trim()}
                >
                  Run Bulk Import
                </button>
              )}
            </div>
          </div>

          {selectedBatch && (
            <div className="meta-grid" aria-label="Selected batch counters">
              <div className="meta-item">
                <dt>Total</dt>
                <dd>{selectedBatch.total_rows}</dd>
              </div>
              <div className="meta-item">
                <dt>Created</dt>
                <dd>{selectedBatch.created_count}</dd>
              </div>
              <div className="meta-item">
                <dt>Merged</dt>
                <dd>{selectedBatch.merged_count}</dd>
              </div>
              <div className="meta-item">
                <dt>Duplicate</dt>
                <dd>{selectedBatch.duplicate_count}</dd>
              </div>
              <div className="meta-item">
                <dt>Invalid</dt>
                <dd>{selectedBatch.invalid_count}</dd>
              </div>
              <div className="meta-item">
                <dt>Failed</dt>
                <dd>{selectedBatch.failed_count}</dd>
              </div>
              <div className="meta-item">
                <dt>Pending</dt>
                <dd>{selectedBatch.pending_count}</dd>
              </div>
            </div>
          )}

          {!selectedBatch && previewSummary && (
            <div className="meta-grid" aria-label="Preview summary counts">
              <div className="meta-item">
                <dt>Total</dt>
                <dd>{previewSummary.total_rows}</dd>
              </div>
              <div className="meta-item">
                <dt>Would Create</dt>
                <dd>{previewSummary.would_create}</dd>
              </div>
              <div className="meta-item">
                <dt>Would Merge</dt>
                <dd>{previewSummary.would_merge}</dd>
              </div>
              <div className="meta-item">
                <dt>Duplicates</dt>
                <dd>{previewSummary.duplicates}</dd>
              </div>
              <div className="meta-item">
                <dt>Invalid</dt>
                <dd>{previewSummary.invalid}</dd>
              </div>
            </div>
          )}

          {activeItems.length > 0 && (
            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">
                  {selectedBatch ? `Batch Results (${selectedBatch.status})` : "Dry-Run Preview Rows"}
                </h3>
                <div className="action-row">
                  {selectedBatch && (
                    <>
                      <select
                        aria-label="Filter batch rows by status"
                        className="filter-input compact-select"
                        value={statusFilter}
                        onChange={(e) => {
                          const next = e.target.value as "" | ImportItemStatus;
                          setStatusFilter(next);
                          void loadBatchDetail(selectedBatch.id, next);
                        }}
                      >
                        <option value="">All statuses</option>
                        <option value="created">created</option>
                        <option value="merged">merged</option>
                        <option value="duplicate">duplicate</option>
                        <option value="invalid">invalid</option>
                        <option value="failed">failed</option>
                        <option value="pending">pending</option>
                      </select>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        onClick={() => void handleExportBatch()}
                      >
                        Export Batch Results CSV
                      </button>
                    </>
                  )}
                </div>
              </div>
              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th>Row</th>
                      <th>Status</th>
                      <th>Type</th>
                      <th>Defanged / Raw Value</th>
                      <th>Error / Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeItems.map((r, idx) => (
                      <tr key={`${r.row_number}-${idx}`}>
                        <td>{r.row_number}</td>
                        <td>
                          <span className="tiny-pill">{r.item_status}</span>
                        </td>
                        <td>{r.detected_ioc_type ?? "—"}</td>
                        <td>
                          <code>{r.defanged_value ?? r.raw_value}</code>
                        </td>
                        <td>{r.error_message ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Recent Import Batches</h3>
            {batches.length === 0 ? (
              <p className="muted-line">No bulk import batches recorded yet.</p>
            ) : (
              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Format</th>
                      <th>Status</th>
                      <th>Total / C / M / D / I</th>
                      <th>Duration</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {batches.map((b) => (
                      <tr key={b.id}>
                        <td>{b.source_name}</td>
                        <td>{b.input_format}</td>
                        <td>
                          <span className="tiny-pill">{b.status}</span>
                        </td>
                        <td>
                          {b.total_rows} / {b.created_count} / {b.merged_count} / {b.duplicate_count}{" "}
                          / {b.invalid_count}
                        </td>
                        <td>{b.duration_ms} ms</td>
                        <td>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => {
                              setStatusFilter("");
                              void loadBatchDetail(b.id, "");
                            }}
                          >
                            View
                          </button>
                        </td>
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
