import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { createPortal } from "react-dom";
import { getFrontendEnv } from "../../lib/env";
import { extractSafeApiError, sanitizeUserError } from "../../lib/errorSafety";
import type { AuthUser } from "../auth/types";

export type SourceType = "rss" | "atom" | "json_api" | "advisory_feed" | "manual";
export type SourceCategory =
  | "cert_advisory"
  | "news"
  | "vulnerability"
  | "threat_research"
  | "ioc_feed";
export type SourceStatus = "never_fetched" | "ok" | "error" | "rate_limited";
export type ReliabilityTier =
  | "A_completely_reliable"
  | "B_usually_reliable"
  | "C_fairly_reliable"
  | "D_not_usually_reliable"
  | "E_unreliable"
  | "F_cannot_be_judged";
export type SourceScope = "org" | "shared";

interface IntelligenceSource {
  id: string;
  organization_id: string | null;
  scope: SourceScope;
  name: string;
  url: string;
  source_type: SourceType;
  category: SourceCategory;
  region: string;
  is_enabled: boolean;
  poll_interval_minutes: number;
  reliability_tier: ReliabilityTier;
  reliability_notes: string | null;
  last_fetched_at: string | null;
  last_status: SourceStatus;
  last_error: string | null;
  consecutive_failures?: number;
  next_retry_at?: string | null;
  is_backing_off?: boolean;
  auth_mode?: string;
  privacy_classification?: string;
  last_health_status?: string;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

interface SchedulerHealth {
  total_active_sources: number;
  backing_off_count: number;
  max_consecutive_failures: number;
  next_earliest_retry_at: string | null;
}

interface SourcesViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const TIER_META: Record<ReliabilityTier, { short: string; label: string; className: string }> = {
  A_completely_reliable: { short: "A", label: "A — Completely Reliable", className: "epistemic-badge epistemic-fact" },
  B_usually_reliable: { short: "B", label: "B — Usually Reliable", className: "epistemic-badge epistemic-fact" },
  C_fairly_reliable: { short: "C", label: "C — Fairly Reliable", className: "epistemic-badge epistemic-claim" },
  D_not_usually_reliable: { short: "D", label: "D — Not Usually Reliable", className: "epistemic-badge epistemic-assessment" },
  E_unreliable: { short: "E", label: "E — Unreliable", className: "epistemic-badge epistemic-hypothesis" },
  F_cannot_be_judged: { short: "F", label: "F — Cannot Be Judged", className: "tiny-pill tiny-pill-muted" },
};

const STATUS_LABELS: Record<SourceStatus, string> = {
  never_fetched: "Never fetched",
  ok: "OK",
  error: "Error",
  rate_limited: "Rate limited",
};

const BLOCKED_ERROR_RE = /cloudflare|403|forbidden|blocked|challenge|access denied|waf|unavailable|timed out|timeout|unreachable/i;

function formatLabel(raw: string): string {
  return raw
    .replaceAll("_", " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function getSourceStatusBadge(src: IntelligenceSource): { label: string; className: string } {
  if (src.last_status === "error" && src.last_error && BLOCKED_ERROR_RE.test(src.last_error)) {
    return { label: "Blocked / Unavailable", className: "epistemic-badge epistemic-hypothesis" };
  }
  if (src.last_status === "rate_limited") {
    return { label: "Rate limited", className: "epistemic-badge epistemic-assessment" };
  }
  if (src.last_status === "ok") {
    return { label: "OK", className: "epistemic-badge epistemic-fact" };
  }
  return { label: STATUS_LABELS[src.last_status] ?? "Unknown", className: "tiny-pill tiny-pill-muted" };
}

function extractApiError(body: unknown, status: number): string {
  return extractSafeApiError(body, status, "Sources request");
}

export function SourcesView({ currentUser, csrfToken }: SourcesViewProps) {
  const isMountedRef = useRef(true);
  const isAdmin = currentUser?.role === "admin";
  const canManageOrg = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [sources, setSources] = useState<IntelligenceSource[]>([]);
  const [schedulerHealth, setSchedulerHealth] = useState<SchedulerHealth | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [detailSource, setDetailSource] = useState<IntelligenceSource | null>(null);

  // Filters
  const [categoryFilter, setCategoryFilter] = useState<"" | SourceCategory>("");
  const [typeFilter, setTypeFilter] = useState<"" | SourceType>("");
  const [regionFilter, setRegionFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | SourceStatus>("");

  // Create / Edit form
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [sourceType, setSourceType] = useState<SourceType>("rss");
  const [category, setCategory] = useState<SourceCategory>("cert_advisory");
  const [region, setRegion] = useState("global");
  const [pollInterval, setPollInterval] = useState(60);
  const [reliabilityTier, setReliabilityTier] = useState<ReliabilityTier>("F_cannot_be_judged");
  const [reliabilityNotes, setReliabilityNotes] = useState("");
  const [scope, setScope] = useState<SourceScope>("org");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setUrl("");
    setSourceType("rss");
    setCategory("cert_advisory");
    setRegion("global");
    setPollInterval(60);
    setReliabilityTier("F_cannot_be_judged");
    setReliabilityNotes("");
    setScope("org");
  };

  const loadSources = useCallback(async () => {
    if (!currentUser) {
      setSources([]);
      setSchedulerHealth(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const params = new URLSearchParams();
      if (categoryFilter) params.set("category", categoryFilter);
      if (typeFilter) params.set("source_type", typeFilter);
      if (regionFilter.trim()) params.set("region", regionFilter.trim().toLowerCase());
      if (statusFilter) params.set("last_status", statusFilter);

      const resp = await globalThis.fetch(
        `${apiBaseUrl}/sources${params.size ? `?${params}` : ""}`,
        {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }
      );
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setSources((body as { items: IntelligenceSource[] }).items);

      // Fetch scheduler health summary best-effort so older mocks/backends still work cleanly.
      try {
        const healthResp = await globalThis.fetch(`${apiBaseUrl}/sources/scheduler-health`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        });
        if (healthResp.ok && isMountedRef.current) {
          const healthBody = (await healthResp.json().catch(() => null)) as SchedulerHealth | null;
          if (healthBody && typeof healthBody.total_active_sources === "number") {
            setSchedulerHealth(healthBody);
          } else {
            setSchedulerHealth(null);
          }
        } else if (isMountedRef.current) {
          setSchedulerHealth(null);
        }
      } catch {
        if (isMountedRef.current) setSchedulerHealth(null);
      }
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Sources request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load intelligence sources."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, categoryFilter, typeFilter, regionFilter, statusFilter]);

  useEffect(() => {
    void loadSources();
  }, [loadSources]);

  const canModifySource = (src: IntelligenceSource): boolean => {
    if (src.scope === "shared") return isAdmin;
    return canManageOrg;
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to save sources.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();

    try {
      const isEdit = editingId !== null;
      const endpoint = isEdit ? `${apiBaseUrl}/sources/${editingId}` : `${apiBaseUrl}/sources`;
      const payload: Record<string, unknown> = {
        name,
        url,
        source_type: sourceType,
        category,
        region,
        poll_interval_minutes: Number(pollInterval),
        reliability_tier: reliabilityTier,
        reliability_notes: reliabilityNotes.trim() || null,
      };
      if (!isEdit) payload.scope = scope;

      const resp = await globalThis.fetch(endpoint, {
        method: isEdit ? "PATCH" : "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(payload),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      resetForm();
      setNotice(isEdit ? "Source updated." : "Source registered (never_fetched).");
      await loadSources();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save source.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleToggle = async (src: IntelligenceSource) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to toggle sources.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/sources/${src.id}`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ is_enabled: !src.is_enabled }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(`${src.name} ${src.is_enabled ? "disabled" : "enabled"}.`);
      await loadSources();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to toggle source.");
    }
  };

  const handleDelete = async (src: IntelligenceSource) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to delete sources.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/sources/${src.id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      if (editingId === src.id) resetForm();
      setNotice(`Deleted source: ${src.name}.`);
      await loadSources();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete source.");
    }
  };

  const handleSeedPresets = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to seed presets.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/sources/presets/seed`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { created: number; skipped_existing: number };
      if (!isMountedRef.current) return;
      setNotice(
        `Public presets processed: ${data.created} created, ${data.skipped_existing} already registered (no live fetch performed).`
      );
      await loadSources();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to seed presets.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const startEdit = (src: IntelligenceSource) => {
    setEditingId(src.id);
    setName(src.name);
    setUrl(src.url);
    setSourceType(src.source_type);
    setCategory(src.category);
    setRegion(src.region);
    setPollInterval(src.poll_interval_minutes);
    setReliabilityTier(src.reliability_tier);
    setReliabilityNotes(src.reliability_notes ?? "");
    setScope(src.scope);
    setNotice(null);
    setErrorMessage(null);
  };

  const handleRepairCatalog = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Please refresh your session.");
      return;
    }
    setSaving(true);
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
      await loadSources();
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(sanitizeUserError(err, "Failed to sync and activate working feeds."));
      }
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleExportCatalog60 = async () => {
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/sources/catalog-60/export.csv`, {
        method: "GET",
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      const csvText = await resp.text();
      const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "threatnex-sources-catalog-60.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      if (isMountedRef.current) {
        setNotice("Exported 60-source curated CTI catalog CSV.");
      }
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(sanitizeUserError(err, "Failed to export 60-source catalog CSV."));
      }
    }
  };

  return (
    <section className="status-card" aria-labelledby="sources-heading">
      <div className="status-header">
        <div>
          <h2 id="sources-heading" className="panel-title">
            Intelligence Source Registry (M11)
          </h2>
          <p className="panel-subtitle">
            Manage shared and org-private free CTI feeds with SSRF-guarded URLs and Admiralty
            reliability tiers. Live fetching starts in M12 — all newly registered sources remain
            honestly marked Never fetched.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {isAdmin && (
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => void handleRepairCatalog()}
                disabled={saving}
              >
                Sync &amp; Activate Working Feeds
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void handleExportCatalog60()}
              disabled={saving}
            >
              Export 60-Source Catalog CSV
            </button>
            {isAdmin && (
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => void handleSeedPresets()}
                disabled={saving}
              >
                Seed Public Presets
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadSources()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh Sources"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to inspect or manage intelligence sources.</p>
      )}

      {currentUser && !canManageOrg && (
        <p className="muted-line">
          Read-only viewer access: you can view registered sources, but analyst or admin role is
          required to manage org sources (admin only for shared sources).
        </p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Source Registry Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          {schedulerHealth && (
            <div
              className="ok-box"
              role="region"
              aria-label="Scheduler Health"
              data-testid="scheduler-health-strip"
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: "1rem",
                alignItems: "center",
                marginBottom: "0.75rem",
              }}
            >
              <strong>Scheduler Health:</strong>
              <span>Active sources: {schedulerHealth.total_active_sources}</span>
              <span>Backing off: {schedulerHealth.backing_off_count}</span>
              <span>Max failures: {schedulerHealth.max_consecutive_failures}</span>
              <span>
                Next retry:{" "}
                {schedulerHealth.next_earliest_retry_at
                  ? schedulerHealth.next_earliest_retry_at
                  : "None"}
              </span>
            </div>
          )}

          <div className="filter-row">
            <label className="form-field">
              <span>Category Filter</span>
              <select
                className="filter-input"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as "" | SourceCategory)}
              >
                <option value="">All categories</option>
                <option value="cert_advisory">cert_advisory</option>
                <option value="news">news</option>
                <option value="vulnerability">vulnerability</option>
                <option value="threat_research">threat_research</option>
                <option value="ioc_feed">ioc_feed</option>
              </select>
            </label>

            <label className="form-field">
              <span>Type Filter</span>
              <select
                className="filter-input"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as "" | SourceType)}
              >
                <option value="">All types</option>
                <option value="rss">rss</option>
                <option value="atom">atom</option>
                <option value="json_api">json_api</option>
                <option value="advisory_feed">advisory_feed</option>
                <option value="manual">manual</option>
              </select>
            </label>

            <label className="form-field">
              <span>Region Filter</span>
              <input
                type="text"
                className="filter-input"
                value={regionFilter}
                onChange={(e) => setRegionFilter(e.target.value)}
                placeholder="global, india..."
              />
            </label>

            <label className="form-field">
              <span>Status Filter</span>
              <select
                className="filter-input"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "" | SourceStatus)}
              >
                <option value="">All statuses</option>
                <option value="never_fetched">Never fetched</option>
                <option value="ok">OK</option>
                <option value="error">Error</option>
                <option value="rate_limited">Rate limited</option>
              </select>
            </label>
          </div>

          {canManageOrg && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleSubmit(e)}>
              <h3 className="sub-card-title">
                {editingId ? "Edit Intelligence Source" : "Register Intelligence Source"}
              </h3>
              <div className="form-grid">
                <label className="form-field">
                  <span>Source Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="CISA Advisories"
                    maxLength={160}
                    required
                  />
                </label>

                <label className="form-field form-field-wide">
                  <span>Feed URL (SSRF-guarded)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://www.cisa.gov/cybersecurity-advisories/all.xml"
                    maxLength={2048}
                    required
                  />
                </label>

                <label className="form-field">
                  <span>Source Type</span>
                  <select
                    className="filter-input"
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value as SourceType)}
                  >
                    <option value="rss">rss</option>
                    <option value="atom">atom</option>
                    <option value="json_api">json_api</option>
                    <option value="advisory_feed">advisory_feed</option>
                    <option value="manual">manual</option>
                  </select>
                </label>

                <label className="form-field">
                  <span>Category</span>
                  <select
                    className="filter-input"
                    value={category}
                    onChange={(e) => setCategory(e.target.value as SourceCategory)}
                  >
                    <option value="cert_advisory">cert_advisory</option>
                    <option value="news">news</option>
                    <option value="vulnerability">vulnerability</option>
                    <option value="threat_research">threat_research</option>
                    <option value="ioc_feed">ioc_feed</option>
                  </select>
                </label>

                <label className="form-field">
                  <span>Region</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    maxLength={64}
                    required
                  />
                </label>

                <label className="form-field">
                  <span>Poll Interval (minutes)</span>
                  <input
                    type="number"
                    min={15}
                    max={10080}
                    className="filter-input"
                    value={pollInterval}
                    onChange={(e) => setPollInterval(Number(e.target.value))}
                    required
                  />
                </label>

                <label className="form-field">
                  <span>Admiralty Reliability Tier</span>
                  <select
                    className="filter-input"
                    value={reliabilityTier}
                    onChange={(e) => setReliabilityTier(e.target.value as ReliabilityTier)}
                  >
                    {Object.entries(TIER_META).map(([val, meta]) => (
                      <option key={val} value={val}>
                        {meta.label}
                      </option>
                    ))}
                  </select>
                </label>

                {!editingId && (
                  <label className="form-field">
                    <span>Scope</span>
                    <select
                      className="filter-input"
                      value={scope}
                      onChange={(e) => setScope(e.target.value as SourceScope)}
                    >
                      <option value="org">org (private)</option>
                      {isAdmin && <option value="shared">shared (global)</option>}
                    </select>
                  </label>
                )}

                <label className="form-field form-field-wide">
                  <span>Reliability Notes</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={reliabilityNotes}
                    onChange={(e) => setReliabilityNotes(e.target.value)}
                    maxLength={2000}
                    placeholder="Corroboration guidance or source context"
                  />
                </label>
              </div>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={saving}>
                  {editingId ? "Update Source" : "Add Source"}
                </button>
                {editingId && (
                  <button
                    type="button"
                    className="action-btn action-btn-secondary"
                    onClick={resetForm}
                  >
                    Cancel Edit
                  </button>
                )}
              </div>
            </form>
          )}

          {loading && sources.length === 0 ? (
            <p className="muted-line">Loading intelligence sources...</p>
          ) : sources.length === 0 ? (
            <p className="muted-line">No intelligence sources match the current filters.</p>
          ) : (
            <div className="table-scroll">
              <table className="schema-table">
                <thead>
                  <tr>
                    <th>Source Name</th>
                    <th>Region / Category</th>
                    <th>Health Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sources.map((src) => {
                    const editable = canModifySource(src);
                    const badge = getSourceStatusBadge(src);
                    return (
                      <tr key={src.id}>
                        <td>
                          <div className="mono-strong">{src.name}</div>
                        </td>
                        <td>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.3rem", alignItems: "center" }}>
                            <span className="tiny-pill tiny-pill-muted">{src.region}</span>
                            <span className="tiny-pill tiny-pill-muted">{formatLabel(src.category)}</span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.35rem", alignItems: "center" }}>
                            <span
                              className={badge.className}
                              title={src.last_error ? sanitizeUserError(src.last_error, "Feed unavailable.") : undefined}
                            >
                              {badge.label}
                            </span>
                            {(src.is_backing_off || (src.consecutive_failures ?? 0) > 0) && (
                              <span
                                className={
                                  src.is_backing_off
                                    ? "epistemic-badge epistemic-hypothesis"
                                    : "epistemic-badge epistemic-assessment"
                                }
                                data-testid={`backoff-badge-${src.id}`}
                              >
                                {src.is_backing_off ? "Backing off" : "Failures"} (
                                {src.consecutive_failures ?? 0})
                              </span>
                            )}
                          </div>
                        </td>
                        <td>
                          <div className="action-row">
                            {editable && (
                              <button
                                type="button"
                                className="action-btn action-btn-secondary action-btn-compact"
                                onClick={() => void handleToggle(src)}
                              >
                                {src.is_enabled ? "Disable" : "Enable"}
                              </button>
                            )}
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              onClick={() => setDetailSource(src)}
                            >
                              Details
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {detailSource &&
            createPortal(
              <div
                role="dialog"
                aria-modal="true"
                aria-label={`${detailSource.name} details`}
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
                onClick={() => setDetailSource(null)}
              >
                <div
                  className="sub-card"
                  style={{
                    position: "relative",
                    width: "100%",
                    maxWidth: "560px",
                    maxHeight: "85vh",
                    overflowY: "auto",
                    padding: "1.25rem",
                    gap: "0.75rem",
                  }}
                  onClick={(e) => e.stopPropagation()}
                >
                  <div className="status-header">
                    <div>
                      <h3 className="sub-card-title">{detailSource.name}</h3>
                      <p className="muted-line">{detailSource.region} · {formatLabel(detailSource.category)} · {detailSource.source_type}</p>
                    </div>
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setDetailSource(null)}
                    >
                      Close
                    </button>
                  </div>
                  <div className="meta-grid">
                    <div className="meta-item"><dt>Scope</dt><dd>{detailSource.scope}</dd></div>
                    <div className="meta-item"><dt>Status</dt><dd>{detailSource.is_enabled ? "Enabled" : "Disabled"}</dd></div>
                    <div className="meta-item"><dt>Poll Interval</dt><dd>{detailSource.poll_interval_minutes}m</dd></div>
                    <div className="meta-item"><dt>Reliability</dt><dd>{TIER_META[detailSource.reliability_tier].label}</dd></div>
                  </div>
                  <div className="invite-block">
                    <div className="revision-meta">Feed URL</div>
                    <div className="mono-strong" style={{ wordBreak: "break-all" }}>{detailSource.url}</div>
                  </div>
                  {detailSource.last_error && (
                    <div className="error-box">
                      <strong>Last Fetch Note:</strong> {sanitizeUserError(detailSource.last_error, "Feed unavailable.")}
                    </div>
                  )}
                  {detailSource.next_retry_at && (
                    <p className="muted-line">Next retry: {detailSource.next_retry_at}</p>
                  )}
                  {detailSource.reliability_notes && (
                    <p className="muted-line">{detailSource.reliability_notes}</p>
                  )}
                  {canModifySource(detailSource) && (
                    <div className="action-row">
                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        onClick={() => {
                          startEdit(detailSource);
                          setDetailSource(null);
                        }}
                      >
                        Edit Source
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        onClick={() => {
                          void handleDelete(detailSource);
                          setDetailSource(null);
                        }}
                      >
                        Delete Source
                      </button>
                    </div>
                  )}
                </div>
              </div>,
              document.body
            )}
        </>
      )}
    </section>
  );
}
