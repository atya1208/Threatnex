import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import { formatAnalystTimestamp } from "../../lib/timeFormat";
import type { AuthUser } from "../auth/types";

type CampaignType =
  | "espionage"
  | "ransomware"
  | "financial_fraud"
  | "supply_chain"
  | "disinformation"
  | "sabotage"
  | "credential_harvesting"
  | "opportunistic"
  | "other"
  | "unknown";
type CampaignStatus = "active" | "suspected" | "contained" | "historic" | "unknown";
type EpistemicLabel = "observed_fact" | "source_claim" | "analyst_assessment" | "hypothesis";
type Classification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type CampaignLinkType =
  | "threat_actor_link"
  | "malware_link"
  | "ioc_link"
  | "intel_item"
  | "certin_advisory"
  | "external_report"
  | "analyst_note";
type KillChainPhase =
  | "reconnaissance"
  | "resource_development"
  | "initial_access"
  | "execution"
  | "persistence"
  | "privilege_escalation"
  | "defense_evasion"
  | "credential_access"
  | "discovery"
  | "lateral_movement"
  | "collection"
  | "command_and_control"
  | "exfiltration"
  | "impact"
  | "unspecified";

interface CampaignItem {
  id: string;
  organization_id: string | null;
  is_shared: boolean;
  name: string;
  slug: string;
  aliases: string[];
  campaign_type: CampaignType;
  status: CampaignStatus;
  objective: string | null;
  description: string | null;
  target_sectors: string[];
  target_regions: string[];
  cve_ids: string[];
  mitre_techniques: string[];
  first_observed_at: string | null;
  last_observed_at: string | null;
  confidence: number;
  epistemic_label: EpistemicLabel;
  classification: Classification;
  link_count: number;
  updated_at: string;
}

interface CampaignLinkItem {
  id: string;
  organization_id: string | null;
  campaign_id: string;
  link_type: CampaignLinkType;
  kill_chain_phase: KillChainPhase;
  source_name: string;
  source_reference_url: string | null;
  summary: string;
  confidence: number;
  epistemic_label: string;
  event_at: string | null;
  source_record_present: boolean;
  linked_label: string | null;
  linked_defanged_value: string | null;
  linked_ioc_type: string | null;
  linked_url: string | null;
  created_at: string;
}

interface CampaignDetail extends CampaignItem {
  links: CampaignLinkItem[];
  by_link_type: Record<string, number>;
  by_kill_chain_phase: Record<string, number>;
  has_campaign_evidence: boolean;
  evidence_limitation_notice: string | null;
}

interface CampaignFacets {
  by_campaign_type: Record<string, number>;
  by_status: Record<string, number>;
  by_region: Record<string, number>;
  total_links: number;
}

interface CampaignsViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const CAMPAIGN_TYPES: CampaignType[] = [
  "espionage",
  "ransomware",
  "financial_fraud",
  "supply_chain",
  "disinformation",
  "sabotage",
  "credential_harvesting",
  "opportunistic",
  "other",
  "unknown",
];

const KILL_CHAIN_PHASES: KillChainPhase[] = [
  "unspecified",
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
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
  return `Campaign request failed (HTTP ${status}).`;
}

function splitCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function CampaignsView({ currentUser, csrfToken }: CampaignsViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [items, setItems] = useState<CampaignItem[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<CampaignFacets>({
    by_campaign_type: {},
    by_status: {},
    by_region: {},
    total_links: 0,
  });
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<CampaignDetail | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState<"" | CampaignType>("");
  const [statusFilter, setStatusFilter] = useState<"" | CampaignStatus>("");
  const [regionFilter, setRegionFilter] = useState("");
  const [cveFilter, setCveFilter] = useState("");
  const [mitreFilter, setMitreFilter] = useState("");

  // Create form
  const [newName, setNewName] = useState("");
  const [newAliases, setNewAliases] = useState("");
  const [newType, setNewType] = useState<CampaignType>("espionage");
  const [newStatus, setNewStatus] = useState<CampaignStatus>("active");
  const [newObjective, setNewObjective] = useState("");
  const [newSectors, setNewSectors] = useState("");
  const [newRegions, setNewRegions] = useState("");
  const [newCves, setNewCves] = useState("");
  const [newMitre, setNewMitre] = useState("");
  const [newFirstObs, setNewFirstObs] = useState("");
  const [newLastObs, setNewLastObs] = useState("");
  const [newConfidence, setNewConfidence] = useState("65");
  const [newEpistemic, setNewEpistemic] = useState<EpistemicLabel>("analyst_assessment");
  const [newTlp, setNewTlp] = useState<Classification>("tlp_amber");
  const [newShared, setNewShared] = useState(false);
  const [newDesc, setNewDesc] = useState("");

  // Link / Timeline form
  const [lnkType, setLnkType] = useState<CampaignLinkType>("external_report");
  const [lnkPhase, setLnkPhase] = useState<KillChainPhase>("initial_access");
  const [lnkTargetId, setLnkTargetId] = useState("");
  const [lnkEventAt, setLnkEventAt] = useState("");
  const [lnkSourceName, setLnkSourceName] = useState("");
  const [lnkSourceUrl, setLnkSourceUrl] = useState("");
  const [lnkSummary, setLnkSummary] = useState("");
  const [lnkConfidence, setLnkConfidence] = useState("60");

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

  const loadCampaigns = useCallback(async () => {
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
    if (typeFilter) params.set("campaign_type", typeFilter);
    if (statusFilter) params.set("status", statusFilter);
    if (regionFilter.trim()) params.set("target_region", regionFilter.trim());
    if (cveFilter.trim()) params.set("cve_id", cveFilter.trim());
    if (mitreFilter.trim()) params.set("mitre_technique", mitreFilter.trim());
    const qs = params.toString() ? `?${params.toString()}` : "";

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/campaigns${qs}`, {
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { items: CampaignItem[]; total: number; facets: CampaignFacets };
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
      setErrorMessage(err instanceof Error ? err.message : "Unable to load campaigns.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, search, typeFilter, statusFilter, regionFilter, cveFilter, mitreFilter]);

  const loadDetail = useCallback(
    async (campaignId: string) => {
      if (!currentUser || !campaignId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/campaigns/${campaignId}`, {
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
        if (!isMountedRef.current) return;
        setDetail(body as CampaignDetail);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(err instanceof Error ? err.message : "Unable to load campaign detail.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadCampaigns();
  }, [loadCampaigns]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/campaigns`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          name: newName,
          aliases: splitCsv(newAliases),
          campaign_type: newType,
          status: newStatus,
          objective: newObjective.trim() || null,
          target_sectors: splitCsv(newSectors),
          target_regions: splitCsv(newRegions),
          cve_ids: splitCsv(newCves),
          mitre_techniques: splitCsv(newMitre),
          first_observed_at: newFirstObs ? new Date(newFirstObs).toISOString() : null,
          last_observed_at: newLastObs ? new Date(newLastObs).toISOString() : null,
          confidence: Number(newConfidence),
          epistemic_label: newEpistemic,
          classification: newTlp,
          description: newDesc.trim() || null,
          is_shared: isAdmin && newShared,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const created = body as CampaignItem;
      if (!isMountedRef.current) return;
      setNewName("");
      setNewAliases("");
      setNewObjective("");
      setNewSectors("");
      setNewRegions("");
      setNewCves("");
      setNewMitre("");
      setNewFirstObs("");
      setNewLastObs("");
      setNewDesc("");
      setSelectedId(created.id);
      setNotice(`Created campaign profile '${created.name}'.`);
      await loadCampaigns();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to create campaign.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleAddLink = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedId || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    const targetPayload: Record<string, string> = {};
    if (lnkType === "threat_actor_link") targetPayload.threat_actor_id = lnkTargetId.trim();
    if (lnkType === "malware_link") targetPayload.malware_id = lnkTargetId.trim();
    if (lnkType === "ioc_link") targetPayload.ioc_id = lnkTargetId.trim();
    if (lnkType === "intel_item") targetPayload.intelligence_item_id = lnkTargetId.trim();
    if (lnkType === "certin_advisory") targetPayload.certin_advisory_id = lnkTargetId.trim();

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/campaigns/${selectedId}/links`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          link_type: lnkType,
          kill_chain_phase: lnkPhase,
          ...targetPayload,
          source_name: lnkSourceName,
          source_reference_url: lnkSourceUrl.trim() || null,
          summary: lnkSummary,
          confidence: Number(lnkConfidence),
          event_at: lnkEventAt ? new Date(lnkEventAt).toISOString() : null,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setLnkTargetId("");
      setLnkEventAt("");
      setLnkSourceName("");
      setLnkSourceUrl("");
      setLnkSummary("");
      setNotice("Campaign timeline event linked cleanly.");
      await Promise.all([loadDetail(selectedId), loadCampaigns()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to attach campaign link.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDeleteLink = async (linkId: string) => {
    if (!selectedId || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/campaigns/${selectedId}/links/${linkId}`,
        {
          method: "DELETE",
          headers: { "X-CSRF-Token": csrfToken },
          credentials: "include",
        }
      );
      if (!resp.ok) {
        throw new Error(extractApiError(await resp.json().catch(() => null), resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Campaign link removed.");
      await Promise.all([loadDetail(selectedId), loadCampaigns()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete link.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="campaigns-heading">
      <div className="status-header">
        <div>
          <h2 id="campaigns-heading" className="panel-title">
            Campaign Intelligence (M26)
          </h2>
          <p className="panel-subtitle">
            Hybrid shared &amp; org-private campaign tracking with chronological kill-chain
            timelines, linked actors/malware/IOCs, CVEs, and strict no-leak scoping.
          </p>
        </div>
        {currentUser && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadCampaigns()}
            disabled={loading || busy}
          >
            {loading ? "Loading..." : "Refresh"}
          </button>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to browse campaign profiles.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Campaign Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Campaign summary counts">
            <div className="meta-item">
              <dt>Total Campaigns</dt>
              <dd>{total}</dd>
            </div>
            <div className="meta-item">
              <dt>Active</dt>
              <dd>{facets.by_status.active ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Espionage</dt>
              <dd>{facets.by_campaign_type.espionage ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Ransomware</dt>
              <dd>{facets.by_campaign_type.ransomware ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Linked Events / Entities</dt>
              <dd>{facets.total_links}</dd>
            </div>
          </div>

          <div className="filter-row">
            <label className="form-field">
              <span>Search</span>
              <input
                type="text"
                className="filter-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Name, alias, objective..."
              />
            </label>
            <label className="form-field">
              <span>Campaign Type</span>
              <select
                className="filter-input"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as "" | CampaignType)}
              >
                <option value="">All types</option>
                {CAMPAIGN_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label className="form-field">
              <span>Status</span>
              <select
                className="filter-input"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "" | CampaignStatus)}
              >
                <option value="">All statuses</option>
                <option value="active">active</option>
                <option value="suspected">suspected</option>
                <option value="contained">contained</option>
                <option value="historic">historic</option>
                <option value="unknown">unknown</option>
              </select>
            </label>
            <label className="form-field">
              <span>Target Region</span>
              <input
                type="text"
                className="filter-input"
                value={regionFilter}
                onChange={(e) => setRegionFilter(e.target.value)}
                placeholder="India, APAC..."
              />
            </label>
            <label className="form-field">
              <span>CVE ID</span>
              <input
                type="text"
                className="filter-input"
                value={cveFilter}
                onChange={(e) => setCveFilter(e.target.value)}
                placeholder="CVE-2026-1234"
              />
            </label>
            <label className="form-field">
              <span>MITRE Technique</span>
              <input
                type="text"
                className="filter-input"
                value={mitreFilter}
                onChange={(e) => setMitreFilter(e.target.value)}
                placeholder="T1190"
              />
            </label>
          </div>

          {canManage && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleCreate(e)}>
              <h3 className="sub-card-title">Create Campaign Profile</h3>
              <div className="filter-row">
                <label className="form-field">
                  <span>Campaign Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="Operation Example"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Aliases (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newAliases}
                    onChange={(e) => setNewAliases(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Type</span>
                  <select
                    className="filter-input"
                    value={newType}
                    onChange={(e) => setNewType(e.target.value as CampaignType)}
                  >
                    {CAMPAIGN_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-field">
                  <span>Status</span>
                  <select
                    className="filter-input"
                    value={newStatus}
                    onChange={(e) => setNewStatus(e.target.value as CampaignStatus)}
                  >
                    <option value="active">active</option>
                    <option value="suspected">suspected</option>
                    <option value="contained">contained</option>
                    <option value="historic">historic</option>
                    <option value="unknown">unknown</option>
                  </select>
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Objective</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newObjective}
                    onChange={(e) => setNewObjective(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Target Sectors (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newSectors}
                    onChange={(e) => setNewSectors(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Target Regions (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newRegions}
                    onChange={(e) => setNewRegions(e.target.value)}
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>CVEs (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newCves}
                    onChange={(e) => setNewCves(e.target.value)}
                    placeholder="CVE-2026-1234"
                  />
                </label>
                <label className="form-field">
                  <span>MITRE Techniques (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newMitre}
                    onChange={(e) => setNewMitre(e.target.value)}
                    placeholder="T1190, T1566.001"
                  />
                </label>
                <label className="form-field">
                  <span>First Observed</span>
                  <input
                    type="datetime-local"
                    className="filter-input"
                    value={newFirstObs}
                    onChange={(e) => setNewFirstObs(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Last Observed</span>
                  <input
                    type="datetime-local"
                    className="filter-input"
                    value={newLastObs}
                    onChange={(e) => setNewLastObs(e.target.value)}
                  />
                </label>
              </div>
              <div className="filter-row">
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
                <label className="form-field">
                  <span>Epistemic Label</span>
                  <select
                    className="filter-input"
                    value={newEpistemic}
                    onChange={(e) => setNewEpistemic(e.target.value as EpistemicLabel)}
                  >
                    <option value="analyst_assessment">analyst_assessment</option>
                    <option value="source_claim">source_claim</option>
                    <option value="hypothesis">hypothesis</option>
                    <option value="observed_fact">observed_fact</option>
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
              <label className="form-field">
                <span>Description</span>
                <input
                  type="text"
                  className="filter-input"
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                />
              </label>
              <div className="action-row">
                {isAdmin && (
                  <label className="tiny-pill tiny-pill-muted">
                    <input
                      type="checkbox"
                      checked={newShared}
                      onChange={(e) => setNewShared(e.target.checked)}
                    />{" "}
                    Shared global campaign (admin only)
                  </label>
                )}
                <button type="submit" className="action-btn" disabled={busy}>
                  Create Campaign Profile
                </button>
              </div>
            </form>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Campaign Directory</h3>
            {items.length === 0 ? (
              <p className="muted-line">No campaign profiles match the current filters.</p>
            ) : (
              <ul className="revision-list">
                {items.map((c) => (
                  <li key={c.id} className="revision-item">
                    <div className="revision-top">
                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        onClick={() => setSelectedId(c.id)}
                      >
                        {c.name}
                      </button>
                      <span className="tiny-pill">{c.campaign_type}</span>
                      <span className="tiny-pill tiny-pill-muted">{c.status}</span>
                      <span className="tiny-pill tiny-pill-muted">
                        confidence: {c.confidence}%
                      </span>
                      <span className="tiny-pill tiny-pill-muted">
                        {c.is_shared ? "Shared" : "Org-Private"}
                      </span>
                      <span className="tiny-pill tiny-pill-muted">links: {c.link_count}</span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {detail && (
            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">
                  Chronological Kill-Chain Timeline &amp; Linked Entities — {detail.name}
                </h3>
                <div className="action-row">
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => {
                      globalThis.location.hash = `#/reports?context=campaign&id=${encodeURIComponent(detail.id)}`;
                    }}
                  >
                    Draft Report
                  </button>
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => {
                      globalThis.location.hash = `#/hunting-room?seed_type=campaign&seed_id=${encodeURIComponent(detail.id)}`;
                    }}
                  >
                    Open in Hunting Room
                  </button>
                </div>
              </div>
              <div className="flag-row">
                <span className="epistemic-badge epistemic-claim">{detail.epistemic_label}</span>
                <span className="tiny-pill tiny-pill-muted">
                  confidence: {detail.confidence}%
                </span>
                <span className="tiny-pill tiny-pill-muted">{detail.classification}</span>
                {detail.cve_ids.map((cve) => (
                  <span key={cve} className="tiny-pill">
                    {cve}
                  </span>
                ))}
                {detail.mitre_techniques.map((tech) => (
                  <span key={tech} className="tiny-pill">
                    {tech}
                  </span>
                ))}
              </div>

              {detail.objective && <p className="revision-desc">Objective: {detail.objective}</p>}
              {detail.description && <p className="revision-desc">{detail.description}</p>}

              {!detail.has_campaign_evidence && detail.evidence_limitation_notice && (
                <div className="error-box" role="status" aria-label="Campaign Evidence Warning">
                  <strong>Evidence Limitation:</strong> {detail.evidence_limitation_notice}
                </div>
              )}

              {canManage && (
                <form className="auth-form" onSubmit={(e) => void handleAddLink(e)}>
                  <h4>Attach Timeline Event / Entity Link</h4>
                  <div className="filter-row">
                    <label className="form-field">
                      <span>Link Type</span>
                      <select
                        className="filter-input"
                        value={lnkType}
                        onChange={(e) => setLnkType(e.target.value as CampaignLinkType)}
                      >
                        <option value="external_report">external_report</option>
                        <option value="analyst_note">analyst_note</option>
                        <option value="threat_actor_link">threat_actor_link</option>
                        <option value="malware_link">malware_link</option>
                        <option value="ioc_link">ioc_link</option>
                        <option value="intel_item">intel_item</option>
                        <option value="certin_advisory">certin_advisory</option>
                      </select>
                    </label>
                    <label className="form-field">
                      <span>Kill-Chain Phase</span>
                      <select
                        className="filter-input"
                        value={lnkPhase}
                        onChange={(e) => setLnkPhase(e.target.value as KillChainPhase)}
                      >
                        {KILL_CHAIN_PHASES.map((ph) => (
                          <option key={ph} value={ph}>
                            {ph}
                          </option>
                        ))}
                      </select>
                    </label>
                    {(lnkType === "threat_actor_link" ||
                      lnkType === "malware_link" ||
                      lnkType === "ioc_link" ||
                      lnkType === "intel_item" ||
                      lnkType === "certin_advisory") && (
                      <label className="form-field">
                        <span>Target Record UUID</span>
                        <input
                          type="text"
                          className="filter-input"
                          value={lnkTargetId}
                          onChange={(e) => setLnkTargetId(e.target.value)}
                          required
                        />
                      </label>
                    )}
                    <label className="form-field">
                      <span>Event Timestamp (optional)</span>
                      <input
                        type="datetime-local"
                        className="filter-input"
                        value={lnkEventAt}
                        onChange={(e) => setLnkEventAt(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="filter-row">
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
                        placeholder="https://report.example.org/campaign"
                      />
                    </label>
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
                        min={0}
                        max={100}
                        className="filter-input"
                        value={lnkConfidence}
                        onChange={(e) => setLnkConfidence(e.target.value)}
                        required
                      />
                    </label>
                  </div>
                  <div className="action-row">
                    <button type="submit" className="action-btn" disabled={busy}>
                      Attach Campaign Link
                    </button>
                  </div>
                </form>
              )}

              {detail.links.length === 0 ? (
                <p className="muted-line">No timeline events or linked entities attached.</p>
              ) : (
                <ul className="revision-list">
                  {detail.links.map((lnk) => {
                    const safeUrl = safeExternalUrl(lnk.source_reference_url);
                    return (
                      <li key={lnk.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">{lnk.kill_chain_phase}</span>
                          <span className="tiny-pill tiny-pill-muted">{lnk.link_type}</span>
                          <span className="tiny-pill tiny-pill-muted">{lnk.source_name}</span>
                          <span
                            className="tiny-pill tiny-pill-muted"
                            title={lnk.event_at ?? undefined}
                          >
                            {lnk.event_at ? formatAnalystTimestamp(lnk.event_at) : "Undated"}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">
                            {lnk.organization_id ? "Org-Private" : "Shared"}
                          </span>
                        </div>
                        {lnk.linked_defanged_value && (
                          <div className="revision-meta">
                            Linked IOC: <code className="mono-strong">{lnk.linked_defanged_value}</code>
                          </div>
                        )}
                        {!lnk.linked_defanged_value && lnk.linked_label && (
                          <div className="revision-meta">Linked: {lnk.linked_label}</div>
                        )}
                        <div className="revision-desc">{lnk.summary}</div>
                        <div className="action-row">
                          {safeUrl && (
                            <a href={safeUrl} target="_blank" rel="noopener noreferrer">
                              Source Report
                            </a>
                          )}
                          {canManage && (isAdmin || lnk.organization_id !== null) && (
                            <button
                              type="button"
                              className="action-btn action-btn-secondary"
                              onClick={() => void handleDeleteLink(lnk.id)}
                              disabled={busy}
                            >
                              Delete Link
                            </button>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    
      <div className="mt-4">
        <AnalystNotebook
          contextKey="campaigns::workbench"
          contextLabel="Campaign Analysis"
          compact={true}
          onSendToReport={() => {
            globalThis.location.hash = "#/reports";
          }}
        />
      </div>
    </section>
  );
}
