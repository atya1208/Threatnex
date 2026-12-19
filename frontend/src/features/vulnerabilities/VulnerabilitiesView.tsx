import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type VulnSeverity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type ExploitationStatus =
  | "known_exploited"
  | "poc_public"
  | "suspected"
  | "not_observed"
  | "unknown";
type RemediationStatus =
  | "unpatched"
  | "workaround_available"
  | "patch_available"
  | "mitigated"
  | "accepted_risk"
  | "not_applicable"
  | "unknown";
type EpistemicLabel = "observed_fact" | "source_claim" | "analyst_assessment" | "hypothesis";
type Classification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type VulnLinkType =
  | "certin_advisory"
  | "intel_item"
  | "campaign_link"
  | "threat_actor_link"
  | "malware_link"
  | "ioc_link"
  | "external_advisory"
  | "analyst_note";

interface VulnerabilityItem {
  id: string;
  organization_id: string | null;
  is_shared: boolean;
  cve_id: string;
  title: string;
  description: string | null;
  severity: VulnSeverity;
  cvss_score: number | null;
  cvss_vector: string | null;
  cwe_ids: string[];
  affected_vendors: string[];
  affected_products: string[];
  exploitation_status: ExploitationStatus;
  is_kev: boolean;
  kev_due_date: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  epss_date?: string | null;
  epss_updated_at?: string | null;
  remediation_status: RemediationStatus;
  remediation_notes: string | null;
  source_name: string;
  source_reference_url: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  confidence: number;
  epistemic_label: EpistemicLabel;
  classification: Classification;
  link_count: number;
  created_at: string;
  updated_at: string;
}

interface VulnerabilityLinkItem {
  id: string;
  organization_id: string | null;
  vulnerability_id: string;
  link_type: VulnLinkType;
  certin_advisory_id: string | null;
  intelligence_item_id: string | null;
  campaign_id: string | null;
  threat_actor_id: string | null;
  malware_id: string | null;
  ioc_id: string | null;
  source_name: string;
  source_reference_url: string | null;
  summary: string;
  confidence: number;
  epistemic_label: string;
  observed_at: string | null;
  source_record_present: boolean;
  linked_label: string | null;
  linked_defanged_value: string | null;
  linked_ioc_type: string | null;
  linked_url: string | null;
  created_at: string;
}

interface VulnerabilityDetail extends VulnerabilityItem {
  links: VulnerabilityLinkItem[];
  has_evidence_links: boolean;
  limitations: string[];
}

interface VulnerabilityFacets {
  by_severity: Record<string, number>;
  by_exploitation_status: Record<string, number>;
  by_remediation_status: Record<string, number>;
  kev_count: number;
  total_links: number;
}

interface SyncResponse {
  cves_discovered: number;
  vulnerabilities_created: number;
  vulnerabilities_existing: number;
  links_created: number;
  links_skipped: number;
  is_shared: boolean;
}

interface VulnerabilitiesViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low", "info", "unknown"];
const EXPLOITATION_STATUSES: ExploitationStatus[] = [
  "known_exploited",
  "poc_public",
  "suspected",
  "not_observed",
  "unknown",
];
const REMEDIATION_STATUSES: RemediationStatus[] = [
  "unpatched",
  "workaround_available",
  "patch_available",
  "mitigated",
  "accepted_risk",
  "not_applicable",
  "unknown",
];
const LINK_TYPES: VulnLinkType[] = [
  "certin_advisory",
  "intel_item",
  "campaign_link",
  "threat_actor_link",
  "malware_link",
  "ioc_link",
  "external_advisory",
  "analyst_note",
];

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
    if ("detail" in body && typeof body.detail === "string") return body.detail;
    if (
      "error" in body &&
      body.error &&
      typeof body.error === "object" &&
      "message" in body.error &&
      typeof body.error.message === "string"
    ) {
      return body.error.message;
    }
  }
  return `Vulnerability request failed (HTTP ${status}).`;
}

function splitCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function VulnerabilitiesView({ currentUser, csrfToken }: VulnerabilitiesViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<VulnerabilityFacets>({
    by_severity: {},
    by_exploitation_status: {},
    by_remediation_status: {},
    kev_count: 0,
    total_links: 0,
  });
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"" | VulnSeverity>("");
  const [exploitFilter, setExploitFilter] = useState<"" | ExploitationStatus>("");
  const [kevFilter, setKevFilter] = useState<"" | "true" | "false">("");
  const [remediationFilter, setRemediationFilter] = useState<"" | RemediationStatus>("");
  const [vendorFilter, setVendorFilter] = useState("");
  const [cweFilter, setCweFilter] = useState("");

  // Create form
  const [newCveId, setNewCveId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState<VulnSeverity>("high");
  const [newCvss, setNewCvss] = useState("");
  const [newCvssVector, setNewCvssVector] = useState("");
  const [newCwes, setNewCwes] = useState("");
  const [newVendors, setNewVendors] = useState("");
  const [newProducts, setNewProducts] = useState("");
  const [newExploit, setNewExploit] = useState<ExploitationStatus>("unknown");
  const [newIsKev, setNewIsKev] = useState(false);
  const [newKevDue, setNewKevDue] = useState("");
  const [newRemediation, setNewRemediation] = useState<RemediationStatus>("unknown");
  const [newRemediationNotes, setNewRemediationNotes] = useState("");
  const [newSourceName, setNewSourceName] = useState("");
  const [newSourceUrl, setNewSourceUrl] = useState("");
  const [newPublishedAt, setNewPublishedAt] = useState("");
  const [newConfidence, setNewConfidence] = useState("65");
  const [newEpistemic, setNewEpistemic] = useState<EpistemicLabel>("source_claim");
  const [newTlp, setNewTlp] = useState<Classification>("tlp_green");
  const [newShared, setNewShared] = useState(false);
  const [newDesc, setNewDesc] = useState("");

  // Attach Link form
  const [lnkType, setLnkType] = useState<VulnLinkType>("external_advisory");
  const [lnkTargetId, setLnkTargetId] = useState("");
  const [lnkSourceName, setLnkSourceName] = useState("");
  const [lnkSourceUrl, setLnkSourceUrl] = useState("");
  const [lnkSummary, setLnkSummary] = useState("");
  const [lnkConfidence, setLnkConfidence] = useState("60");
  const [lnkShared, setLnkShared] = useState(false);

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

  const loadVulnerabilities = useCallback(async () => {
    if (!currentUser) {
      setItems([]);
      setDetail(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    const params = new URLSearchParams();
    if (search.trim()) params.set("search", search.trim());
    if (severityFilter) params.set("severity", severityFilter);
    if (exploitFilter) params.set("exploitation_status", exploitFilter);
    if (kevFilter) params.set("is_kev", kevFilter);
    if (remediationFilter) params.set("remediation_status", remediationFilter);
    if (vendorFilter.trim()) params.set("vendor", vendorFilter.trim());
    if (cweFilter.trim()) params.set("cwe_id", cweFilter.trim());
    const qs = params.toString() ? `?${params.toString()}` : "";

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/vulnerabilities${qs}`, {
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as {
        items: VulnerabilityItem[];
        total: number;
        facets: VulnerabilityFacets;
      };
      if (!isMountedRef.current) return;
      setItems(data.items);
      setTotal(data.total);
      setFacets(data.facets);
      setSelectedId((prev) => {
        if (prev && data.items.some((i) => i.id === prev)) return prev;
        return data.items[0]?.id ?? "";
      });
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to load vulnerabilities.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [
    currentUser,
    search,
    severityFilter,
    exploitFilter,
    kevFilter,
    remediationFilter,
    vendorFilter,
    cweFilter,
  ]);

  const loadDetail = useCallback(
    async (vulnId: string) => {
      if (!currentUser || !vulnId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/vulnerabilities/${vulnId}`, {
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
        if (!isMountedRef.current) return;
        setDetail(body as VulnerabilityDetail);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setDetail(null);
        setErrorMessage(
          err instanceof Error ? err.message : "Failed to load vulnerability details."
        );
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadVulnerabilities();
  }, [loadVulnerabilities]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const handleSync = async () => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/vulnerabilities/sync-from-sources`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ is_shared: false }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const res = body as SyncResponse;
      if (!isMountedRef.current) return;
      setNotice(
        `Offline sync complete: discovered ${res.cves_discovered} CVEs (${res.vulnerabilities_created} created, ${res.vulnerabilities_existing} existing), links ${res.links_created} created / ${res.links_skipped} skipped.`
      );
      await loadVulnerabilities();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to sync CVEs from sources.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();

    const cvssVal = newCvss.trim() ? Number(newCvss.trim()) : null;
    const payload = {
      cve_id: newCveId.trim(),
      title: newTitle.trim(),
      description: newDesc.trim() || null,
      severity: newSeverity,
      cvss_score: cvssVal,
      cvss_vector: newCvssVector.trim() || null,
      cwe_ids: splitCsv(newCwes),
      affected_vendors: splitCsv(newVendors),
      affected_products: splitCsv(newProducts),
      exploitation_status: newExploit,
      is_kev: newIsKev,
      kev_due_date: newKevDue.trim() || null,
      remediation_status: newRemediation,
      remediation_notes: newRemediationNotes.trim() || null,
      source_name: newSourceName.trim(),
      source_reference_url: newSourceUrl.trim() || null,
      published_at: newPublishedAt.trim() || null,
      confidence: Number(newConfidence) || 50,
      epistemic_label: newEpistemic,
      classification: newTlp,
      is_shared: isAdmin ? newShared : false,
    };

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/vulnerabilities`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(payload),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const created = body as VulnerabilityItem;
      if (!isMountedRef.current) return;
      setNotice(`Created vulnerability record ${created.cve_id}.`);
      setNewCveId("");
      setNewTitle("");
      setNewDesc("");
      setNewCvss("");
      setNewCvssVector("");
      setNewCwes("");
      setNewVendors("");
      setNewProducts("");
      setNewKevDue("");
      setNewRemediationNotes("");
      setNewSourceName("");
      setNewSourceUrl("");
      setNewPublishedAt("");
      setNewIsKev(false);
      setNewShared(false);
      setSelectedId(created.id);
      await loadVulnerabilities();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to create vulnerability.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleAttachLink = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    const targetId = lnkTargetId.trim() || null;

    const payload: Record<string, unknown> = {
      link_type: lnkType,
      certin_advisory_id: lnkType === "certin_advisory" ? targetId : null,
      intelligence_item_id: lnkType === "intel_item" ? targetId : null,
      campaign_id: lnkType === "campaign_link" ? targetId : null,
      threat_actor_id: lnkType === "threat_actor_link" ? targetId : null,
      malware_id: lnkType === "malware_link" ? targetId : null,
      ioc_id: lnkType === "ioc_link" ? targetId : null,
      source_name: lnkSourceName.trim(),
      source_reference_url: lnkSourceUrl.trim() || null,
      summary: lnkSummary.trim(),
      confidence: Number(lnkConfidence) || 50,
      epistemic_label: "source_claim",
      is_shared: isAdmin ? lnkShared : false,
    };

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/vulnerabilities/${detail.id}/links`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(payload),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(`Attached ${lnkType} link to ${detail.cve_id}.`);
      setLnkTargetId("");
      setLnkSourceName("");
      setLnkSourceUrl("");
      setLnkSummary("");
      setLnkShared(false);
      await Promise.all([loadDetail(detail.id), loadVulnerabilities()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to attach vulnerability link.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDeleteLink = async (linkId: string) => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/vulnerabilities/${detail.id}/links/${linkId}`,
        {
          method: "DELETE",
          headers: { "X-CSRF-Token": csrfToken },
          credentials: "include",
        }
      );
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Removed vulnerability link.");
      await Promise.all([loadDetail(detail.id), loadVulnerabilities()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete link.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const critHighCount = (facets.by_severity.critical ?? 0) + (facets.by_severity.high ?? 0);
  const kevKnownCount = Math.max(
    facets.kev_count ?? 0,
    facets.by_exploitation_status.known_exploited ?? 0
  );
  const unpatchedCount = facets.by_remediation_status.unpatched ?? 0;

  return (
    <section className="status-card" aria-labelledby="vuln-heading">
      <div className="status-header">
        <div>
          <h2 id="vuln-heading" className="panel-title">
            Vulnerability Intelligence (M27)
          </h2>
          <p className="panel-subtitle">
            CVE registry, CVSS/CWE &amp; KEV status, remediation tracking, and linked advisories,
            campaigns, actors, malware, and IOCs. Offline deterministic sync only.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManage && (
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleSync()}
                disabled={busy || loading}
              >
                {busy ? "Working..." : "Sync CVEs from Ingested Sources"}
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadVulnerabilities()}
              disabled={loading}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to browse and manage vulnerability intelligence.</p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="info-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid">
            <div className="meta-item">
              <dt>Total CVEs</dt>
              <dd>{total}</dd>
            </div>
            <div className="meta-item">
              <dt>Critical / High</dt>
              <dd>{critHighCount}</dd>
            </div>
            <div className="meta-item">
              <dt>KEV / Known Exploited</dt>
              <dd>{kevKnownCount}</dd>
            </div>
            <div className="meta-item">
              <dt>Unpatched</dt>
              <dd>{unpatchedCount}</dd>
            </div>
            <div className="meta-item">
              <dt>Linked Intelligence</dt>
              <dd>{facets.total_links}</dd>
            </div>
          </div>

          <div className="filter-row" aria-label="Vulnerability filters">
            <label className="form-field">
              <span>Search</span>
              <input
                type="text"
                className="filter-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="CVE ID, title, product..."
              />
            </label>
            <label className="form-field">
              <span>Severity</span>
              <select
                className="filter-input"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as "" | VulnSeverity)}
              >
                <option value="">All</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field">
              <span>Exploitation</span>
              <select
                className="filter-input"
                value={exploitFilter}
                onChange={(e) => setExploitFilter(e.target.value as "" | ExploitationStatus)}
              >
                <option value="">All</option>
                {EXPLOITATION_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field">
              <span>KEV</span>
              <select
                className="filter-input"
                value={kevFilter}
                onChange={(e) => setKevFilter(e.target.value as "" | "true" | "false")}
              >
                <option value="">All</option>
                <option value="true">KEV only</option>
                <option value="false">Non-KEV</option>
              </select>
            </label>
            <label className="form-field">
              <span>Remediation</span>
              <select
                className="filter-input"
                value={remediationFilter}
                onChange={(e) => setRemediationFilter(e.target.value as "" | RemediationStatus)}
              >
                <option value="">All</option>
                {REMEDIATION_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field">
              <span>Vendor</span>
              <input
                type="text"
                className="filter-input"
                value={vendorFilter}
                onChange={(e) => setVendorFilter(e.target.value)}
                placeholder="e.g. openssl"
              />
            </label>
            <label className="form-field">
              <span>CWE ID</span>
              <input
                type="text"
                className="filter-input"
                value={cweFilter}
                onChange={(e) => setCweFilter(e.target.value)}
                placeholder="CWE-79"
              />
            </label>
          </div>

          {canManage && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleCreate(e)}>
              <h3 className="sub-card-title">Create CVE Record</h3>
              <div className="filter-row">
                <label className="form-field">
                  <span>CVE ID</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newCveId}
                    onChange={(e) => setNewCveId(e.target.value)}
                    placeholder="CVE-2026-1234"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Title</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    placeholder="Remote code execution in..."
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Severity</span>
                  <select
                    className="filter-input"
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as VulnSeverity)}
                  >
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-field">
                  <span>CVSS Score (0–10)</span>
                  <input
                    type="number"
                    step="0.1"
                    min="0"
                    max="10"
                    className="filter-input"
                    value={newCvss}
                    onChange={(e) => setNewCvss(e.target.value)}
                    placeholder="Optional"
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>CVSS Vector</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newCvssVector}
                    onChange={(e) => setNewCvssVector(e.target.value)}
                    placeholder="CVSS:3.1/AV:N/..."
                  />
                </label>
                <label className="form-field">
                  <span>CWE IDs (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newCwes}
                    onChange={(e) => setNewCwes(e.target.value)}
                    placeholder="CWE-78, CWE-79"
                  />
                </label>
                <label className="form-field">
                  <span>Vendors (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newVendors}
                    onChange={(e) => setNewVendors(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Products (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newProducts}
                    onChange={(e) => setNewProducts(e.target.value)}
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Exploitation Status</span>
                  <select
                    className="filter-input"
                    value={newExploit}
                    onChange={(e) => setNewExploit(e.target.value as ExploitationStatus)}
                  >
                    {EXPLOITATION_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-field">
                  <span>Remediation Status</span>
                  <select
                    className="filter-input"
                    value={newRemediation}
                    onChange={(e) => setNewRemediation(e.target.value as RemediationStatus)}
                  >
                    {REMEDIATION_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-field">
                  <span>Source Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newSourceName}
                    onChange={(e) => setNewSourceName(e.target.value)}
                    placeholder="CERT-In / CISA KEV / NVD"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Source URL (optional)</span>
                  <input
                    type="url"
                    className="filter-input"
                    value={newSourceUrl}
                    onChange={(e) => setNewSourceUrl(e.target.value)}
                    placeholder="https://..."
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Published At (ISO, optional)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newPublishedAt}
                    onChange={(e) => setNewPublishedAt(e.target.value)}
                    placeholder="2026-12-01T00:00:00Z"
                  />
                </label>
                <label className="form-field">
                  <span>KEV Due Date (ISO, optional)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newKevDue}
                    onChange={(e) => setNewKevDue(e.target.value)}
                    placeholder="2026-12-30T00:00:00Z"
                  />
                </label>
                <label className="form-field">
                  <span>Confidence (0–100)</span>
                  <input
                    type="number"
                    min="0"
                    max="100"
                    className="filter-input"
                    value={newConfidence}
                    onChange={(e) => setNewConfidence(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Epistemic Label</span>
                  <select
                    className="filter-input"
                    value={newEpistemic}
                    onChange={(e) => setNewEpistemic(e.target.value as EpistemicLabel)}
                  >
                    <option value="source_claim">source_claim</option>
                    <option value="observed_fact">observed_fact</option>
                    <option value="analyst_assessment">analyst_assessment</option>
                    <option value="hypothesis">hypothesis</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>TLP</span>
                  <select
                    className="filter-input"
                    value={newTlp}
                    onChange={(e) => setNewTlp(e.target.value as Classification)}
                  >
                    <option value="tlp_clear">tlp_clear</option>
                    <option value="tlp_green">tlp_green</option>
                    <option value="tlp_amber">tlp_amber</option>
                    <option value="tlp_amber_strict">tlp_amber_strict</option>
                    <option value="tlp_red">tlp_red</option>
                    <option value="unclassified">unclassified</option>
                  </select>
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Description</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Remediation Notes</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newRemediationNotes}
                    onChange={(e) => setNewRemediationNotes(e.target.value)}
                  />
                </label>
              </div>
              <div className="action-row">
                <label className="checkbox-inline">
                  <input
                    type="checkbox"
                    checked={newIsKev}
                    onChange={(e) => setNewIsKev(e.target.checked)}
                  />
                  <span>Known Exploited Vulnerability (KEV)</span>
                </label>
                {isAdmin && (
                  <label className="checkbox-inline">
                    <input
                      type="checkbox"
                      checked={newShared}
                      onChange={(e) => setNewShared(e.target.checked)}
                    />
                    <span>Shared Global Record</span>
                  </label>
                )}
                <button type="submit" className="action-btn" disabled={busy}>
                  {busy ? "Saving..." : "Create CVE"}
                </button>
              </div>
            </form>
          )}

          <div className="summary-split">
            <div className="sub-card">
              <h3 className="sub-card-title">CVE Records ({total})</h3>
              {items.length === 0 ? (
                <p className="muted-line">
                  No vulnerabilities recorded yet. Use offline sync or create a CVE record.
                </p>
              ) : (
                <ul className="revision-list">
                  {items.map((item) => {
                    const active = item.id === selectedId;
                    return (
                      <li key={item.id} className="revision-item">
                        <div className="revision-top">
                          <button
                            type="button"
                            className={`action-btn ${active ? "" : "action-btn-secondary"}`}
                            onClick={() => setSelectedId(item.id)}
                          >
                            {item.cve_id}
                          </button>
                          <span className="tiny-pill">{item.severity}</span>
                          {item.is_kev && <span className="tiny-pill">KEV</span>}
                          <span className="tiny-pill tiny-pill-muted">
                            {item.is_shared ? "shared" : "org"}
                          </span>
                        </div>
                        <div className="revision-meta">{item.title}</div>
                        <div className="revision-meta">
                          CVSS: {item.cvss_score !== null ? item.cvss_score.toFixed(1) : "Not scored"}{" "}
                          · {item.remediation_status} · {item.link_count} links
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="sub-card">
              <h3 className="sub-card-title">
                Linked Advisories, Campaigns, Actors, Malware &amp; IOCs
              </h3>
              {!detail ? (
                <p className="muted-line">Select a CVE record to inspect details and links.</p>
              ) : (
                <>
                  <div className="action-row">
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => {
                        globalThis.location.hash = `#/reports?context=vulnerability&id=${encodeURIComponent(detail.id)}`;
                      }}
                    >
                      Draft Report
                    </button>
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => {
                        globalThis.location.hash = `#/hunting-room?seed_type=vulnerability&seed_id=${encodeURIComponent(detail.id)}`;
                      }}
                    >
                      Open in Hunting Room
                    </button>
                    {canManage && (
                      <button
                        type="button"
                        className="action-btn action-btn-compact"
                        disabled={busy}
                        onClick={async () => {
                          if (!csrfToken) return;
                          setBusy(true);
                          setErrorMessage(null);
                          try {
                            const { apiBaseUrl } = getFrontendEnv();
                            const resp = await globalThis.fetch(
                              `${apiBaseUrl}/enrichment/vulnerabilities/${detail.id}/enrich`,
                              {
                                method: "POST",
                                headers: { "X-CSRF-Token": csrfToken },
                                credentials: "include",
                              }
                            );
                            if (!resp.ok) throw new Error(`EPSS/KEV enrich failed (HTTP ${resp.status}).`);
                            setNotice(`Refreshed EPSS/KEV for ${detail.cve_id}.`);
                            await loadDetail(detail.id);
                          } catch (err: unknown) {
                            setErrorMessage(err instanceof Error ? err.message : "EPSS/KEV enrich failed.");
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        Enrich EPSS / KEV
                      </button>
                    )}
                  </div>
                  <dl className="compact-dl">
                    <div>
                      <dt>CVE ID</dt>
                      <dd>{detail.cve_id}</dd>
                    </div>
                    <div>
                      <dt>Title</dt>
                      <dd>{detail.title}</dd>
                    </div>
                    <div>
                      <dt>Severity / Exploitation</dt>
                      <dd>
                        {detail.severity} · {detail.exploitation_status}
                        {detail.is_kev ? " (KEV)" : ""}
                      </dd>
                    </div>
                    <div>
                      <dt>CVSS Score</dt>
                      <dd>
                        {detail.cvss_score !== null
                          ? `${detail.cvss_score.toFixed(1)}${detail.cvss_vector ? ` (${detail.cvss_vector})` : ""}`
                          : "Not scored"}
                      </dd>
                    </div>
                    <div>
                      <dt>EPSS Score</dt>
                      <dd>
                        {typeof detail.epss_score === "number"
                          ? `${(detail.epss_score * 100).toFixed(2)}% (pct ${((detail.epss_percentile ?? 0) * 100).toFixed(1)}%)`
                          : "Not fetched"}
                      </dd>
                    </div>
                    <div>
                      <dt>Published</dt>
                      <dd>{detail.published_at ?? "Not provided"}</dd>
                    </div>
                    <div>
                      <dt>Remediation</dt>
                      <dd>
                        {detail.remediation_status}
                        {detail.remediation_notes ? ` — ${detail.remediation_notes}` : ""}
                      </dd>
                    </div>
                    <div>
                      <dt>CWE IDs</dt>
                      <dd>{detail.cwe_ids.length ? detail.cwe_ids.join(", ") : "None listed"}</dd>
                    </div>
                    <div>
                      <dt>Source</dt>
                      <dd>
                        {detail.source_name}
                        {safeExternalUrl(detail.source_reference_url) && (
                          <>
                            {" "}
                            (
                            <a
                              href={safeExternalUrl(detail.source_reference_url) ?? "#"}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              Reference
                            </a>
                            )
                          </>
                        )}
                      </dd>
                    </div>
                  </dl>

                  {detail.limitations.length > 0 && (
                    <div className="info-box" role="note">
                      <strong>Limitations &amp; Uncertainty:</strong>
                      <ul>
                        {detail.limitations.map((lim, idx) => (
                          <li key={idx}>{lim}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {detail.links.length === 0 ? (
                    <p className="muted-line">No linked intelligence records yet.</p>
                  ) : (
                    <ul className="revision-list">
                      {detail.links.map((lnk) => {
                        const safeRef = safeExternalUrl(lnk.source_reference_url);
                        return (
                          <li key={lnk.id} className="revision-item">
                            <div className="revision-top">
                              <span className="tiny-pill">{lnk.link_type}</span>
                              <span className="tiny-pill tiny-pill-muted">
                                conf {lnk.confidence}%
                              </span>
                              <span className="tiny-pill tiny-pill-muted">
                                {lnk.epistemic_label}
                              </span>
                              {canManage && (
                                <button
                                  type="button"
                                  className="action-btn action-btn-secondary"
                                  onClick={() => void handleDeleteLink(lnk.id)}
                                  disabled={busy}
                                >
                                  Remove
                                </button>
                              )}
                            </div>
                            <div className="revision-meta">{lnk.summary}</div>
                            {lnk.link_type === "ioc_link" && lnk.linked_defanged_value && (
                              <div className="revision-meta">
                                IOC ({lnk.linked_ioc_type ?? "indicator"}):{" "}
                                <span className="mono-strong">{lnk.linked_defanged_value}</span>
                              </div>
                            )}
                            {lnk.link_type !== "ioc_link" && lnk.linked_label && (
                              <div className="revision-meta">Linked: {lnk.linked_label}</div>
                            )}
                            <div className="revision-meta">
                              Source: {lnk.source_name}
                              {safeRef && (
                                <>
                                  {" · "}
                                  <a href={safeRef} target="_blank" rel="noopener noreferrer">
                                    External Reference
                                  </a>
                                </>
                              )}
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}

                  {canManage && (
                    <form className="auth-form" onSubmit={(e) => void handleAttachLink(e)}>
                      <h4 className="sub-card-title">Attach Link</h4>
                      <div className="filter-row">
                        <label className="form-field">
                          <span>Link Type</span>
                          <select
                            className="filter-input"
                            value={lnkType}
                            onChange={(e) => setLnkType(e.target.value as VulnLinkType)}
                          >
                            {LINK_TYPES.map((t) => (
                              <option key={t} value={t}>
                                {t}
                              </option>
                            ))}
                          </select>
                        </label>
                        {lnkType !== "external_advisory" && lnkType !== "analyst_note" && (
                          <label className="form-field">
                            <span>Target UUID</span>
                            <input
                              type="text"
                              className="filter-input"
                              value={lnkTargetId}
                              onChange={(e) => setLnkTargetId(e.target.value)}
                              placeholder="Record UUID"
                              required
                            />
                          </label>
                        )}
                        <label className="form-field">
                          <span>Source Name</span>
                          <input
                            type="text"
                            className="filter-input"
                            value={lnkSourceName}
                            onChange={(e) => setLnkSourceName(e.target.value)}
                            required
                          />
                        </label>
                        <label className="form-field">
                          <span>Reference URL (optional)</span>
                          <input
                            type="url"
                            className="filter-input"
                            value={lnkSourceUrl}
                            onChange={(e) => setLnkSourceUrl(e.target.value)}
                            placeholder="https://..."
                          />
                        </label>
                      </div>
                      <div className="filter-row">
                        <label className="form-field">
                          <span>Summary</span>
                          <input
                            type="text"
                            className="filter-input"
                            value={lnkSummary}
                            onChange={(e) => setLnkSummary(e.target.value)}
                            required
                          />
                        </label>
                        <label className="form-field">
                          <span>Confidence (0–100)</span>
                          <input
                            type="number"
                            min="0"
                            max="100"
                            className="filter-input"
                            value={lnkConfidence}
                            onChange={(e) => setLnkConfidence(e.target.value)}
                          />
                        </label>
                      </div>
                      <div className="action-row">
                        {isAdmin && (
                          <label className="checkbox-inline">
                            <input
                              type="checkbox"
                              checked={lnkShared}
                              onChange={(e) => setLnkShared(e.target.checked)}
                            />
                            <span>Shared Link</span>
                          </label>
                        )}
                        <button type="submit" className="action-btn" disabled={busy}>
                          {busy ? "Attaching..." : "Attach Link"}
                        </button>
                      </div>
                    </form>
                  )}
                </>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
