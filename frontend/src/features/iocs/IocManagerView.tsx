import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";
import { LocalFileHasherCard } from "./LocalFileHasherCard";

type IOCType = "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256" | "email";
type IOCStatus =
  | "new"
  | "active"
  | "monitoring"
  | "benign"
  | "false_positive"
  | "expired"
  | "archived";
type IOCSeverity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type IOCClassification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type IOCEpistemicLabel = "observed_fact" | "source_claim" | "analyst_assessment" | "hypothesis";

interface IOCItem {
  id: string;
  organization_id: string;
  ioc_type: IOCType;
  raw_value: string;
  normalized_value: string;
  defanged_value: string;
  source_name: string;
  source_reference_url: string | null;
  status: IOCStatus;
  severity: IOCSeverity;
  confidence: number;
  classification: IOCClassification;
  epistemic_label: IOCEpistemicLabel;
  tags: string[];
  description: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  sighting_count: number;
  ioc_subtype?: string | null;
  network_scope?: string;
  validation_status?: string;
  validation_warnings?: Array<{ code: string; message: string }>;
  created_at: string;
}

interface IOCFacets {
  by_type: Record<string, number>;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
}

interface IocManagerViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function safeExternalUrl(raw: string | null): string | null {
  if (!raw) return null;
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
  return `IOC request failed (HTTP ${status}).`;
}

export function IocManagerView({ currentUser, csrfToken }: IocManagerViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<IOCItem[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<IOCFacets>({
    by_type: {},
    by_status: {},
    by_severity: {},
  });

  // Filters
  const [typeFilter, setTypeFilter] = useState<"" | IOCType>("");
  const [statusFilter, setStatusFilter] = useState<"" | IOCStatus>("");
  const [severityFilter, setSeverityFilter] = useState<"" | IOCSeverity>("");
  const [classificationFilter, setClassificationFilter] = useState<"" | IOCClassification>("");
  const [tagFilter, setTagFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  // Create form
  const [newType, setNewType] = useState<IOCType>("ipv4");
  const [newValue, setNewValue] = useState("");
  const [onDuplicate, setOnDuplicate] = useState<"reject" | "merge_sighting">("reject");
  const [newSourceName, setNewSourceName] = useState("");
  const [newSourceUrl, setNewSourceUrl] = useState("");
  const [newSeverity, setNewSeverity] = useState<IOCSeverity>("high");
  const [newConfidence, setNewConfidence] = useState("70");
  const [newClassification, setNewClassification] = useState<IOCClassification>("tlp_amber");
  const [newEpistemic, setNewEpistemic] = useState<IOCEpistemicLabel>("source_claim");
  const [newTags, setNewTags] = useState("");
  const [newDescription, setNewDescription] = useState("");

  // Inline edit state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editStatus, setEditStatus] = useState<IOCStatus>("active");
  const [editSeverity, setEditSeverity] = useState<IOCSeverity>("medium");
  const [editConfidence, setEditConfidence] = useState("50");
  const [editTags, setEditTags] = useState("");
  const [editDescription, setEditDescription] = useState("");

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

  const buildFilterQuery = useCallback(() => {
    const params = new URLSearchParams();
    if (typeFilter) params.set("ioc_type", typeFilter);
    if (statusFilter) params.set("status", statusFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (classificationFilter) params.set("classification", classificationFilter);
    if (tagFilter.trim()) params.set("tag", tagFilter.trim());
    if (searchQuery.trim()) params.set("search", searchQuery.trim());
    const qs = params.toString();
    return qs ? `?${qs}` : "";
  }, [typeFilter, statusFilter, severityFilter, classificationFilter, tagFilter, searchQuery]);

  const loadIocs = useCallback(async () => {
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
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs${buildFilterQuery()}`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        signal: controller.signal,
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { items: IOCItem[]; total: number; facets: IOCFacets };
      if (!isMountedRef.current) return;
      setItems(data.items);
      setTotal(data.total);
      setFacets(data.facets);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "IOC request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load IOCs."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, buildFilterQuery]);

  useEffect(() => {
    void loadIocs();
  }, [loadIocs]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to create IOCs.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          ioc_type: newType,
          value: newValue,
          on_duplicate: onDuplicate,
          source_name: newSourceName,
          source_reference_url: newSourceUrl.trim() || null,
          severity: newSeverity,
          confidence: Number(newConfidence),
          classification: newClassification,
          epistemic_label: newEpistemic,
          tags: newTags
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
          description: newDescription.trim() || null,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(
        resp.status === 201 ? "IOC added cleanly." : "Duplicate IOC merged (sighting incremented)."
      );
      setNewValue("");
      setNewSourceUrl("");
      setNewTags("");
      setNewDescription("");
      await loadIocs();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save IOC.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const startEdit = (ioc: IOCItem) => {
    setEditingId(ioc.id);
    setEditStatus(ioc.status);
    setEditSeverity(ioc.severity);
    setEditConfidence(String(ioc.confidence));
    setEditTags(ioc.tags.join(", "));
    setEditDescription(ioc.description ?? "");
  };

  const handleSaveEdit = async (event: FormEvent) => {
    event.preventDefault();
    if (!editingId || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs/${editingId}`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          status: editStatus,
          severity: editSeverity,
          confidence: Number(editConfidence),
          tags: editTags
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
          description: editDescription.trim() || null,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setEditingId(null);
      setNotice("IOC triage updated.");
      await loadIocs();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update IOC.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs/${id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("IOC deleted.");
      await loadIocs();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete IOC.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleCopyDefanged = async (defanged: string) => {
    try {
      await globalThis.navigator?.clipboard?.writeText(defanged);
      setNotice(`Copied defanged value: ${defanged}`);
    } catch {
      setNotice("Clipboard unavailable; copy defanged text manually.");
    }
  };

  const [exportFormat, setExportFormat] = useState<"csv" | "json" | "txt">("csv");
  const [exportDefang, setExportDefang] = useState(true);

  const handleExport = async () => {
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    const baseQuery = buildFilterQuery();
    const sep = baseQuery ? "&" : "?";
    const suffix = exportDefang ? "defanged" : "refanged";
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/iocs/export${baseQuery}${sep}format=${exportFormat}&defang=${exportDefang}`,
        {
          method: "GET",
          credentials: "include",
        }
      );
      if (!resp.ok) throw new Error(`${exportFormat.toUpperCase()} export failed (HTTP ${resp.status}).`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `threatnex-iocs-${suffix}.${exportFormat}`;
      a.click();
      URL.revokeObjectURL(url);
      setNotice(`Exported ${suffix} ${exportFormat.toUpperCase()} cleanly.`);
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof Error ? err.message : `${exportFormat.toUpperCase()} export failed.`
      );
    }
  };

  const activeCount = facets.by_status.active ?? 0;
  const critHighCount = (facets.by_severity.critical ?? 0) + (facets.by_severity.high ?? 0);

  return (
    <section className="status-card" aria-labelledby="iocs-heading">
      <div className="status-header">
        <div>
          <h2 id="iocs-heading" className="panel-title">
            IOC Manager (M19)
          </h2>
          <p className="panel-subtitle">
            Org-private indicator repository with offline validation, canonical normalization,
            defanged display, sighting merges, and formula-safe CSV export.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => {
                globalThis.location.hash = "#/ioc-import";
              }}
            >
              Bulk Import
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => {
                globalThis.location.hash = "#/ioc-classification";
              }}
            >
              Validate &amp; Classify
            </button>
            <select
              aria-label="Export format"
              className="filter-input"
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value as "csv" | "json" | "txt")}
            >
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
              <option value="txt">TXT</option>
            </select>
            <label
              className="panel-subtitle"
              style={{ display: "inline-flex", alignItems: "center", gap: "0.3rem", margin: 0 }}
            >
              <input
                type="checkbox"
                checked={exportDefang}
                onChange={(e) => setExportDefang(e.target.checked)}
              />
              Defang
            </label>
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void handleExport()}
            >
              Export {exportDefang ? "Defanged" : "Refanged"} {exportFormat.toUpperCase()}
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadIocs()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to manage organization IOCs.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>IOC Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="IOC summary counts">
            <div className="meta-item">
              <dt>Total IOCs</dt>
              <dd>{total}</dd>
            </div>
            <div className="meta-item">
              <dt>Active</dt>
              <dd>{activeCount}</dd>
            </div>
            <div className="meta-item">
              <dt>Critical / High</dt>
              <dd>{critHighCount}</dd>
            </div>
            <div className="meta-item">
              <dt>Types Tracked</dt>
              <dd>{Object.keys(facets.by_type).length}</dd>
            </div>
          </div>

          <div className="flag-row" aria-label="IOC breakdown by type">
            {Object.entries(facets.by_type).map(([t, cnt]) => (
              <span key={t} className="tiny-pill tiny-pill-muted">
                {t}: {cnt}
              </span>
            ))}
          </div>

          {canManage && (
            <>
              <LocalFileHasherCard
                onUseHash={(iocType, digest, fileName) => {
                  setNewType(iocType);
                  setNewValue(digest);
                  if (!newSourceName.trim()) {
                    setNewSourceName(`local-file-hash:${fileName}`);
                  }
                }}
              />
              <form className="sub-card auth-form" onSubmit={(e) => void handleCreate(e)}>
              <h3 className="sub-card-title">Add Indicator of Compromise</h3>
              <div className="filter-row">
                <label className="form-field">
                  <span>IOC Type</span>
                  <select
                    className="filter-input"
                    value={newType}
                    onChange={(e) => setNewType(e.target.value as IOCType)}
                  >
                    <option value="ipv4">ipv4</option>
                    <option value="ipv6">ipv6</option>
                    <option value="domain">domain</option>
                    <option value="url">url</option>
                    <option value="md5">md5</option>
                    <option value="sha1">sha1</option>
                    <option value="sha256">sha256</option>
                    <option value="email">email</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>IOC Value (raw or defanged)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newValue}
                    onChange={(e) => setNewValue(e.target.value)}
                    placeholder="198[.]51[.]100[.]12 or hxxps://bad[.]example[.]org"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>On Duplicate</span>
                  <select
                    className="filter-input"
                    value={onDuplicate}
                    onChange={(e) =>
                      setOnDuplicate(e.target.value as "reject" | "merge_sighting")
                    }
                  >
                    <option value="reject">Reject (409)</option>
                    <option value="merge_sighting">Merge Sighting</option>
                  </select>
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Source Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newSourceName}
                    onChange={(e) => setNewSourceName(e.target.value)}
                    placeholder="Internal SOC / CERT-In"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Source Reference URL (optional)</span>
                  <input
                    type="url"
                    className="filter-input"
                    value={newSourceUrl}
                    onChange={(e) => setNewSourceUrl(e.target.value)}
                    placeholder="https://advisory.example.org/ref"
                  />
                </label>
                <label className="form-field">
                  <span>Severity</span>
                  <select
                    className="filter-input"
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as IOCSeverity)}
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
                  <span>Confidence (0–100)</span>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    className="filter-input"
                    value={newConfidence}
                    onChange={(e) => setNewConfidence(e.target.value)}
                    required
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Classification</span>
                  <select
                    className="filter-input"
                    value={newClassification}
                    onChange={(e) => setNewClassification(e.target.value as IOCClassification)}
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
                    value={newEpistemic}
                    onChange={(e) => setNewEpistemic(e.target.value as IOCEpistemicLabel)}
                  >
                    <option value="source_claim">source_claim</option>
                    <option value="observed_fact">observed_fact</option>
                    <option value="analyst_assessment">analyst_assessment</option>
                    <option value="hypothesis">hypothesis</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Tags (comma-separated)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newTags}
                    onChange={(e) => setNewTags(e.target.value)}
                    placeholder="c2, ransomware"
                  />
                </label>
              </div>
              <label className="form-field">
                <span>Description (optional)</span>
                <input
                  type="text"
                  className="filter-input"
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                />
              </label>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={busy}>
                  Add IOC
                </button>
              </div>
            </form>
            </>
          )}

          <div className="filter-row">
            <label className="form-field">
              <span>Type Filter</span>
              <select
                className="filter-input"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as "" | IOCType)}
              >
                <option value="">All types</option>
                <option value="ipv4">ipv4</option>
                <option value="ipv6">ipv6</option>
                <option value="domain">domain</option>
                <option value="url">url</option>
                <option value="md5">md5</option>
                <option value="sha1">sha1</option>
                <option value="sha256">sha256</option>
                <option value="email">email</option>
              </select>
            </label>
            <label className="form-field">
              <span>Status Filter</span>
              <select
                className="filter-input"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "" | IOCStatus)}
              >
                <option value="">All statuses</option>
                <option value="new">new</option>
                <option value="active">active</option>
                <option value="monitoring">monitoring</option>
                <option value="benign">benign</option>
                <option value="false_positive">false_positive</option>
                <option value="expired">expired</option>
                <option value="archived">archived</option>
              </select>
            </label>
            <label className="form-field">
              <span>Severity Filter</span>
              <select
                className="filter-input"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as "" | IOCSeverity)}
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
            <label className="form-field">
              <span>TLP Filter</span>
              <select
                className="filter-input"
                value={classificationFilter}
                onChange={(e) => setClassificationFilter(e.target.value as "" | IOCClassification)}
              >
                <option value="">All TLP levels</option>
                <option value="tlp_clear">tlp_clear</option>
                <option value="tlp_green">tlp_green</option>
                <option value="tlp_amber">tlp_amber</option>
                <option value="tlp_amber_strict">tlp_amber_strict</option>
                <option value="tlp_red">tlp_red</option>
                <option value="unclassified">unclassified</option>
              </select>
            </label>
            <label className="form-field">
              <span>Tag Filter</span>
              <input
                type="text"
                className="filter-input"
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                placeholder="c2, phishing..."
              />
            </label>
            <label className="form-field">
              <span>Search</span>
              <input
                type="text"
                className="filter-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="IOC, source, description..."
              />
            </label>
          </div>

          {items.length === 0 ? (
            <p className="muted-line">No IOCs match the current filters.</p>
          ) : (
            <ul className="revision-list">
              {items.map((ioc) => {
                const refHref = safeExternalUrl(ioc.source_reference_url);
                const isEditing = editingId === ioc.id;
                return (
                  <li key={ioc.id} className="revision-item">
                    <div className="revision-top">
                      <span className="tiny-pill">{ioc.ioc_type}</span>
                      <code className="mono-strong">{ioc.defanged_value}</code>
                      <span className="tiny-pill tiny-pill-muted">{ioc.status}</span>
                      <span className="tiny-pill">{ioc.severity}</span>
                      <span className="tiny-pill tiny-pill-muted">{ioc.confidence}%</span>
                      <span className="tiny-pill tiny-pill-muted">{ioc.classification}</span>
                      <span className="epistemic-badge epistemic-claim">{ioc.epistemic_label}</span>
                      <span className="tiny-pill tiny-pill-muted">
                        sightings: {ioc.sighting_count}
                      </span>
                      {ioc.ioc_subtype && (
                        <span className="tiny-pill tiny-pill-muted">{ioc.ioc_subtype}</span>
                      )}
                      {ioc.network_scope && ioc.network_scope !== "unknown" && (
                        <span className="tiny-pill tiny-pill-muted">{ioc.network_scope}</span>
                      )}
                      {ioc.validation_status === "warning" && (
                        <span className="tiny-pill">warning</span>
                      )}
                    </div>

                    <div className="revision-meta">
                      Source: {ioc.source_name}
                      {refHref && (
                        <>
                          {" · "}
                          <a href={refHref} target="_blank" rel="noopener noreferrer">
                            Reference
                          </a>
                        </>
                      )}
                      {" · First seen: "}
                      {ioc.first_seen_at ?? "Not provided"}
                      {" · Last seen: "}
                      {ioc.last_seen_at ?? "Not provided"}
                    </div>

                    {ioc.tags.length > 0 && (
                      <div className="flag-row">
                        {ioc.tags.map((t) => (
                          <span key={t} className="tiny-pill tiny-pill-muted">
                            #{t}
                          </span>
                        ))}
                      </div>
                    )}

                    {ioc.description && <p className="revision-desc">{ioc.description}</p>}

                    {!isEditing && (
                      <div className="action-row">
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => void handleCopyDefanged(ioc.defanged_value)}
                        >
                          Copy Defanged
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => {
                            globalThis.location.hash = `#/enrichment?ioc=${encodeURIComponent(ioc.id)}`;
                          }}
                        >
                          Enrich
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => {
                            globalThis.location.hash = `#/risk-assessment?ioc=${encodeURIComponent(ioc.id)}`;
                          }}
                        >
                          Assess Risk
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          onClick={() => {
                            globalThis.location.hash = `#/reports?context=ioc&id=${encodeURIComponent(ioc.id)}`;
                          }}
                        >
                          Draft Report
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          onClick={() => {
                            globalThis.location.hash = `#/hunting-room?seed_type=ioc&seed_id=${encodeURIComponent(ioc.id)}`;
                          }}
                        >
                          Open in Hunting Room
                        </button>
                        {canManage && (
                          <>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary"
                              onClick={() => startEdit(ioc)}
                              disabled={busy}
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary"
                              onClick={() => void handleDelete(ioc.id)}
                              disabled={busy}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    )}

                    {canManage && isEditing && (
                      <form className="sub-card auth-form" onSubmit={(e) => void handleSaveEdit(e)}>
                        <div className="filter-row">
                          <label className="form-field">
                            <span>Status</span>
                            <select
                              className="filter-input"
                              value={editStatus}
                              onChange={(e) => setEditStatus(e.target.value as IOCStatus)}
                            >
                              <option value="new">new</option>
                              <option value="active">active</option>
                              <option value="monitoring">monitoring</option>
                              <option value="benign">benign</option>
                              <option value="false_positive">false_positive</option>
                              <option value="expired">expired</option>
                              <option value="archived">archived</option>
                            </select>
                          </label>
                          <label className="form-field">
                            <span>Severity</span>
                            <select
                              className="filter-input"
                              value={editSeverity}
                              onChange={(e) => setEditSeverity(e.target.value as IOCSeverity)}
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
                            <span>Confidence</span>
                            <input
                              type="number"
                              min={0}
                              max={100}
                              className="filter-input"
                              value={editConfidence}
                              onChange={(e) => setEditConfidence(e.target.value)}
                              required
                            />
                          </label>
                        </div>
                        <label className="form-field">
                          <span>Tags</span>
                          <input
                            type="text"
                            className="filter-input"
                            value={editTags}
                            onChange={(e) => setEditTags(e.target.value)}
                          />
                        </label>
                        <label className="form-field">
                          <span>Description</span>
                          <input
                            type="text"
                            className="filter-input"
                            value={editDescription}
                            onChange={(e) => setEditDescription(e.target.value)}
                          />
                        </label>
                        <div className="action-row">
                          <button type="submit" className="action-btn" disabled={busy}>
                            Save Changes
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => setEditingId(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    
      <div className="mt-4">
        <AnalystNotebook
          contextKey="iocs::workbench"
          contextLabel="IOC Investigation"
          compact={true}
          onSendToReport={() => {
            globalThis.location.hash = "#/reports";
          }}
        />
      </div>
    </section>
  );
}
