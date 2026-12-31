import { FeedDetailDrawer, type FeedDrawerItem } from "../feeds/FeedDetailDrawer";
import { FeedSectionHeader } from "../feeds/FeedSectionHeader";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { QuickBookmarkButton } from "../bookmarks/QuickBookmarkButton";
import { downloadCsvFile } from "../../lib/csvExport";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

export type AdvisoryType = "vulnerability_note" | "security_advisory" | "alert" | "guideline";
export type AdvisorySeverity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export type TriageStatus = "new" | "reviewing" | "actionable" | "mitigated" | "archived";
export type AdvisoryScope = "org" | "shared";

interface CertInAdvisory {
  id: string;
  organization_id: string | null;
  scope: AdvisoryScope;
  source_id: string | null;
  intelligence_item_id: string | null;
  advisory_id: string;
  advisory_type: AdvisoryType;
  severity: AdvisorySeverity;
  title: string;
  summary: string | null;
  affected_software: string[];
  cve_ids: string[];
  original_url: string;
  published_at: string | null;
  collected_at: string;
  epistemic_label: string;
  triage_status: TriageStatus;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
}

interface CertInViewProps {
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

function severityBadgeClass(sev: AdvisorySeverity): string {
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
    if ("detail" in body) {
      if (typeof body.detail === "string") return body.detail;
      if (Array.isArray(body.detail) && body.detail.length > 0) {
        const first = body.detail[0] as { msg?: string };
        if (typeof first?.msg === "string") return first.msg;
      }
    }
  }
  return `CERT-In request failed (HTTP ${status}).`;
}

export function CertInView({ currentUser, csrfToken }: CertInViewProps) {
  const [selectedAdv, setSelectedAdv] = useState<FeedDrawerItem | null>(null);
  const isMountedRef = useRef(true);
  const isAdmin = currentUser?.role === "admin";
  const canManageOrg = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<CertInAdvisory[]>([]);
  const [counts, setCounts] = useState<SeverityCounts>({
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    unknown: 0,
  });
  const [showAddForm, setShowAddForm] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [severityFilter, setSeverityFilter] = useState<"" | AdvisorySeverity>("");
  const [typeFilter, setTypeFilter] = useState<"" | AdvisoryType>("");
  const [triageFilter, setTriageFilter] = useState<"" | TriageStatus>("");
  const [searchQuery, setSearchQuery] = useState("");

  // Create form
  const [advisoryId, setAdvisoryId] = useState("");
  const [advisoryType, setAdvisoryType] = useState<AdvisoryType>("vulnerability_note");
  const [severity, setSeverity] = useState<AdvisorySeverity>("high");
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [originalUrl, setOriginalUrl] = useState("");
  const [cveInput, setCveInput] = useState("");
  const [softwareInput, setSoftwareInput] = useState("");
  const [scope, setScope] = useState<AdvisoryScope>("org");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadAdvisories = useCallback(async () => {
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
      if (severityFilter) params.set("severity", severityFilter);
      if (typeFilter) params.set("advisory_type", typeFilter);
      if (triageFilter) params.set("triage_status", triageFilter);
      const q = searchQuery.trim();
      if (q) {
        if (/^CVE-\d{4}-\d+/i.test(q)) {
          params.set("cve_id", q);
        } else {
          params.set("search", q);
        }
      }

      const resp = await globalThis.fetch(
        `${apiBaseUrl}/certin/advisories${params.size ? `?${params}` : ""}`,
        {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }
      );
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { items: CertInAdvisory[]; severity_counts: SeverityCounts };
      if (!isMountedRef.current) return;
      setItems(data.items);
      setCounts(data.severity_counts);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "CERT-In request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load CERT-In advisories."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, severityFilter, typeFilter, triageFilter, searchQuery]);

  useEffect(() => {
    void loadAdvisories();
  }, [loadAdvisories]);

  const canModify = (adv: CertInAdvisory): boolean => {
    if (adv.scope === "shared") return isAdmin;
    return canManageOrg;
  };

  const handleSync = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to sync advisories.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/certin/advisories/sync-from-items`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { scanned_items: number; created: number; skipped_existing: number };
      if (!isMountedRef.current) return;
      setNotice(
        `Sync complete: ${data.scanned_items} scanned, ${data.created} created, ${data.skipped_existing} skipped.`
      );
      await loadAdvisories();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to sync CERT-In advisories.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to register advisories.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/certin/advisories`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          advisory_id: advisoryId,
          advisory_type: advisoryType,
          severity,
          title,
          summary: summary.trim() || null,
          original_url: originalUrl,
          cve_ids: cveInput
            .split(",")
            .map((v) => v.trim())
            .filter(Boolean),
          affected_software: softwareInput
            .split(",")
            .map((v) => v.trim())
            .filter(Boolean),
          scope,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setAdvisoryId("");
      setTitle("");
      setSummary("");
      setOriginalUrl("");
      setCveInput("");
      setSoftwareInput("");
      setNotice("CERT-In advisory registered.");
      await loadAdvisories();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to register advisory.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleTriageChange = async (adv: CertInAdvisory, nextStatus: TriageStatus) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to update triage status.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/certin/advisories/${adv.id}`, {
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
      setNotice(`${adv.advisory_id} updated to ${nextStatus}.`);
      await loadAdvisories();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update triage status.");
    }
  };

  return (
    <section className="status-card" aria-labelledby="certin-heading">
      <FeedSectionHeader
        activeTab="certin"
        title="Official Security Advisories"
        purpose="Structured CERT-In and official advisories with urgency, affected products, and CVE linkage."
      />
      <div className="status-header">
        <div>
          <h2 id="certin-heading" className="panel-title">
            CERT-In Advisory Center
          </h2>
          <p className="panel-subtitle">
            Accessible CERT-In advisories, normalized CIVN/CIAD/CVE identifiers, affected software,
            triage workflow, and verifiable source references (source_claim).
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManageOrg && (
              <>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleSync()}
                  disabled={saving}
                >
                  Sync from Ingested Feeds
                </button>
                <button
                  type="button"
                  className="action-btn action-btn-secondary"
                  onClick={() => setShowAddForm((prev) => !prev)}
                >
                  {showAddForm ? "Hide Add Form" : "+ Add Advisory"}
                </button>
              </>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              disabled={items.length === 0}
              onClick={() =>
                downloadCsvFile(
                  "certin-advisories.csv",
                  ["Title", "Type", "Severity", "Triage", "CVEs", "Published"],
                  items.map((a) => [
                    a.title,
                    a.advisory_type,
                    a.severity,
                    a.triage_status,
                    (a.cve_ids ?? []).join(" "),
                    a.published_at ?? "",
                  ])
                )
              }
            >
              Export CSV
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadAdvisories()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh Advisories"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to view CERT-In advisories.</p>}

      {currentUser && !canManageOrg && (
        <p className="muted-line">
          Read-only viewer access: analysts/admins are required to register or triage advisories.
        </p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>CERT-In Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid">
            <div className="meta-item">
              <dt>Critical</dt>
              <dd>{counts.critical}</dd>
            </div>
            <div className="meta-item">
              <dt>High</dt>
              <dd>{counts.high}</dd>
            </div>
            <div className="meta-item">
              <dt>Medium</dt>
              <dd>{counts.medium}</dd>
            </div>
            <div className="meta-item">
              <dt>Low</dt>
              <dd>{counts.low}</dd>
            </div>
            <div className="meta-item">
              <dt>Unknown</dt>
              <dd>{counts.unknown}</dd>
            </div>
          </div>

          <div className="filter-row">
            <label className="form-field">
              <span>Severity Filter</span>
              <select
                className="filter-input"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as "" | AdvisorySeverity)}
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
              <span>Type Filter</span>
              <select
                className="filter-input"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as "" | AdvisoryType)}
              >
                <option value="">All types</option>
                <option value="vulnerability_note">vulnerability_note</option>
                <option value="security_advisory">security_advisory</option>
                <option value="alert">alert</option>
                <option value="guideline">guideline</option>
              </select>
            </label>

            <label className="form-field">
              <span>Triage Filter</span>
              <select
                className="filter-input"
                value={triageFilter}
                onChange={(e) => setTriageFilter(e.target.value as "" | TriageStatus)}
              >
                <option value="">All triage states</option>
                <option value="new">new</option>
                <option value="reviewing">reviewing</option>
                <option value="actionable">actionable</option>
                <option value="mitigated">mitigated</option>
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
                placeholder="CIVN-2026-0001 or CVE-..."
              />
            </label>
          </div>

                    <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
            <span className="font-semibold text-slate-400">Quick Severity:</span>
            {["", "critical", "high", "medium", "low"].map((sev) => (
              <button
                key={sev || "all"}
                type="button"
                onClick={() => setSeverityFilter(sev as "" | AdvisorySeverity)}
                className={`rounded-full px-3 py-1 font-semibold capitalize transition ${
                  severityFilter === sev
                    ? "bg-cyan-500 text-slate-950"
                    : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                }`}
              >
                {sev || "All"}
              </button>
            ))}
          </div>

          {canManageOrg && showAddForm && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleCreate(e)}>
              <h3 className="sub-card-title">Add CERT-In Advisory</h3>
              <div className="form-grid">
                <label className="form-field">
                  <span>Advisory ID</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={advisoryId}
                    onChange={(e) => setAdvisoryId(e.target.value)}
                    placeholder="CIVN-2026-0001"
                    required
                  />
                </label>

                <label className="form-field">
                  <span>Advisory Type</span>
                  <select
                    className="filter-input"
                    value={advisoryType}
                    onChange={(e) => setAdvisoryType(e.target.value as AdvisoryType)}
                  >
                    <option value="vulnerability_note">vulnerability_note</option>
                    <option value="security_advisory">security_advisory</option>
                    <option value="alert">alert</option>
                    <option value="guideline">guideline</option>
                  </select>
                </label>

                <label className="form-field">
                  <span>Severity</span>
                  <select
                    className="filter-input"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value as AdvisorySeverity)}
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
                  <span>Scope</span>
                  <select
                    className="filter-input"
                    value={scope}
                    onChange={(e) => setScope(e.target.value as AdvisoryScope)}
                  >
                    <option value="org">org (private)</option>
                    {isAdmin && <option value="shared">shared (global)</option>}
                  </select>
                </label>

                <label className="form-field form-field-wide">
                  <span>Advisory Title</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Multiple vulnerabilities in ..."
                    required
                  />
                </label>

                <label className="form-field form-field-wide">
                  <span>Reference URL (SSRF-guarded)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={originalUrl}
                    onChange={(e) => setOriginalUrl(e.target.value)}
                    placeholder="https://www.cert-in.org.in/..."
                    required
                  />
                </label>

                <label className="form-field">
                  <span>CVE IDs (comma-separated)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={cveInput}
                    onChange={(e) => setCveInput(e.target.value)}
                    placeholder="CVE-2026-1234, CVE-2026-5678"
                  />
                </label>

                <label className="form-field">
                  <span>Affected Software (comma-separated)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={softwareInput}
                    onChange={(e) => setSoftwareInput(e.target.value)}
                    placeholder="Apache HTTP Server, OpenSSL"
                  />
                </label>

                <label className="form-field form-field-wide">
                  <span>Summary (plain text)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={summary}
                    onChange={(e) => setSummary(e.target.value)}
                  />
                </label>
              </div>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={saving}>
                  Register Advisory
                </button>
              </div>
            </form>
          )}

          {loading && items.length === 0 ? (
            <p className="muted-line">Loading CERT-In advisories...</p>
          ) : items.length === 0 ? (
            <p className="muted-line">No CERT-In advisories match the current filters.</p>
          ) : (
            <ul className="revision-list">
              {items.map((adv) => {
                const href = safeExternalUrl(adv.original_url);
                return (
                  <li
                    key={adv.id}
                    className="revision-item"
                    style={{ cursor: "pointer" }}
                    onClick={(e) => {
                      if ((e.target as HTMLElement).closest("a, button, select, input")) return;
                      setSelectedAdv({
                        ...adv,
                        id: adv.id,
                        title: `${adv.advisory_id} — ${adv.title}`,
                        summary: adv.summary,
                        source_name_snapshot: "CERT-In",
                        canonical_url: adv.original_url,
                        severity_hint: adv.severity,
                        region: "india",
                        category: "cert_advisory",
                        threat_type: adv.advisory_type,
                        published_at: adv.published_at,
                        collected_at: adv.collected_at,
                      });
                    }}
                  >
                    <div className="revision-top">
                      <span className="mono-strong">{adv.advisory_id}</span>
                      <span className={severityBadgeClass(adv.severity)}>{adv.severity}</span>
                      <span className="epistemic-badge epistemic-claim">{adv.epistemic_label}</span>
                      <span className="tiny-pill tiny-pill-muted">{adv.scope}</span>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => {
                          globalThis.location.hash = `#/reports?context=certin_advisory&id=${encodeURIComponent(adv.id)}`;
                        }}
                      >
                        Draft Report
                      </button>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => {
                          globalThis.location.hash = `#/hunting-room?seed_type=certin_advisory&seed_id=${encodeURIComponent(adv.id)}`;
                        }}
                      >
                        Open in Hunting Room
                      </button>
                    </div>
                    <div>
                      {href ? (
                        <a href={href} target="_blank" rel="noopener noreferrer" className="mono-strong">
                          {adv.title}
                        </a>
                      ) : (
                        <span className="mono-strong">{adv.title}</span>
                      )}
                    </div>
                    {adv.summary && <p className="revision-desc">{adv.summary}</p>}
                    <div className="flag-row">
                      {adv.cve_ids.map((cve) => (
                        <span key={cve} className="tiny-pill">
                          {cve}
                        </span>
                      ))}
                      {adv.affected_software.map((sw) => (
                        <span key={sw} className="tiny-pill tiny-pill-muted">
                          {sw}
                        </span>
                      ))}
                    </div>
                    <div className="action-row">
                      <span className="revision-meta">
                        Published: {adv.published_at ?? "Not provided"} · Collected:{" "}
                        {adv.collected_at}
                      </span>
                      {canModify(adv) ? (
                        <select
                          aria-label={`Triage status for ${adv.advisory_id}`}
                          className="filter-input compact-select"
                          value={adv.triage_status}
                          onChange={(e) =>
                            void handleTriageChange(adv, e.target.value as TriageStatus)
                          }
                        >
                          <option value="new">new</option>
                          <option value="reviewing">reviewing</option>
                          <option value="actionable">actionable</option>
                          <option value="mitigated">mitigated</option>
                          <option value="archived">archived</option>
                        </select>
                      ) : (
                        <span className="tiny-pill tiny-pill-muted">{adv.triage_status}</span>
                      )}
                      <QuickBookmarkButton
                        recordType="certin_advisory"
                        recordId={adv.id}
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
    
      <FeedDetailDrawer
        item={selectedAdv}
        isIndiaMode={true}
        onClose={() => setSelectedAdv(null)}
      />
    </section>
  );
}
