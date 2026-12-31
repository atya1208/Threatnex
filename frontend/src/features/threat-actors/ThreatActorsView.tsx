import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type ActorType = "nation_state" | "cybercrime" | "hacktivist" | "insider" | "unknown";
type Sophistication =
  | "none"
  | "minimal"
  | "intermediate"
  | "advanced"
  | "expert"
  | "strategic"
  | "unknown";
type PrimaryMotivation =
  | "espionage"
  | "financial"
  | "sabotage"
  | "ideology"
  | "notoriety"
  | "unknown";
type ActivityStatus = "active" | "dormant" | "historic" | "unknown";
type EpistemicLabel = "observed_fact" | "source_claim" | "analyst_assessment" | "hypothesis";
type Classification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type EvidenceType =
  | "ioc_link"
  | "intel_item"
  | "certin_advisory"
  | "external_report"
  | "analyst_note";

interface ThreatActorItem {
  id: string;
  organization_id: string | null;
  is_shared: boolean;
  name: string;
  slug: string;
  aliases: string[];
  actor_type: ActorType;
  sophistication: Sophistication;
  primary_motivation: PrimaryMotivation;
  suspected_origin: string | null;
  target_sectors: string[];
  target_regions: string[];
  mitre_techniques: string[];
  description: string | null;
  activity_status: ActivityStatus;
  first_seen_at: string | null;
  last_seen_at: string | null;
  attribution_confidence: number;
  epistemic_label: EpistemicLabel;
  classification: Classification;
  evidence_count: number;
  updated_at: string;
}

interface EvidenceItem {
  id: string;
  organization_id: string | null;
  actor_id: string;
  evidence_type: EvidenceType;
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

interface ThreatActorDetail extends ThreatActorItem {
  evidence: EvidenceItem[];
  has_attribution_evidence: boolean;
  attribution_limitation_notice: string | null;
}

interface ThreatActorFacets {
  by_actor_type: Record<string, number>;
  by_motivation: Record<string, number>;
  by_status: Record<string, number>;
  total_evidence_links: number;
}

interface ThreatActorsViewProps {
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
  return `Threat actor request failed (HTTP ${status}).`;
}

function splitCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function ThreatActorsView({ currentUser, csrfToken }: ThreatActorsViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [actors, setActors] = useState<ThreatActorItem[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<ThreatActorFacets>({
    by_actor_type: {},
    by_motivation: {},
    by_status: {},
    total_evidence_links: 0,
  });
  const [selectedId, setSelectedId] = useState<string>("");
  const [detail, setDetail] = useState<ThreatActorDetail | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState<"" | ActorType>("");
  const [motivationFilter, setMotivationFilter] = useState<"" | PrimaryMotivation>("");
  const [statusFilter, setStatusFilter] = useState<"" | ActivityStatus>("");
  const [regionFilter, setRegionFilter] = useState("");
  const [mitreFilter, setMitreFilter] = useState("");

  // Create form
  const [newName, setNewName] = useState("");
  const [newAliases, setNewAliases] = useState("");
  const [newType, setNewType] = useState<ActorType>("nation_state");
  const [newMotivation, setNewMotivation] = useState<PrimaryMotivation>("espionage");
  const [newStatus, setNewStatus] = useState<ActivityStatus>("active");
  const [newOrigin, setNewOrigin] = useState("");
  const [newSectors, setNewSectors] = useState("");
  const [newRegions, setNewRegions] = useState("");
  const [newMitre, setNewMitre] = useState("");
  const [newConfidence, setNewConfidence] = useState("60");
  const [newEpistemic, setNewEpistemic] = useState<EpistemicLabel>("analyst_assessment");
  const [newTlp, setNewTlp] = useState<Classification>("tlp_amber");
  const [newShared, setNewShared] = useState(false);
  const [newDesc, setNewDesc] = useState("");

  // Evidence form
  const [evType, setEvType] = useState<EvidenceType>("external_report");
  const [evTargetId, setEvTargetId] = useState("");
  const [evSourceName, setEvSourceName] = useState("");
  const [evSourceUrl, setEvSourceUrl] = useState("");
  const [evSummary, setEvSummary] = useState("");
  const [evConfidence, setEvConfidence] = useState("60");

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

  const loadActors = useCallback(async () => {
    if (!currentUser) {
      setActors([]);
      setDetail(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    const params = new URLSearchParams();
    if (search.trim()) params.set("search", search.trim());
    if (typeFilter) params.set("actor_type", typeFilter);
    if (motivationFilter) params.set("primary_motivation", motivationFilter);
    if (statusFilter) params.set("activity_status", statusFilter);
    if (regionFilter.trim()) params.set("target_region", regionFilter.trim());
    if (mitreFilter.trim()) params.set("mitre_technique", mitreFilter.trim());
    const qs = params.toString() ? `?${params.toString()}` : "";

    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/threat-actors${qs}`, {
        credentials: "include",
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as {
        items: ThreatActorItem[];
        total: number;
        facets: ThreatActorFacets;
      };
      if (!isMountedRef.current) return;
      setActors(data.items);
      setTotal(data.total);
      setFacets(data.facets);
      setSelectedId((prev) => {
        if (prev && data.items.some((a) => a.id === prev)) return prev;
        return data.items[0]?.id ?? "";
      });
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Unable to load threat actors.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, search, typeFilter, motivationFilter, statusFilter, regionFilter, mitreFilter]);

  const loadDetail = useCallback(
    async (actorId: string) => {
      if (!currentUser || !actorId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/threat-actors/${actorId}`, {
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
        if (!isMountedRef.current) return;
        setDetail(body as ThreatActorDetail);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(err instanceof Error ? err.message : "Unable to load actor profile.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadActors();
  }, [loadActors]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    } else {
      setDetail(null);
    }
  }, [selectedId, loadDetail]);

  const handleCreateActor = async (event: FormEvent) => {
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
      const resp = await globalThis.fetch(`${apiBaseUrl}/threat-actors`, {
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
          actor_type: newType,
          primary_motivation: newMotivation,
          activity_status: newStatus,
          suspected_origin: newOrigin.trim() || null,
          target_sectors: splitCsv(newSectors),
          target_regions: splitCsv(newRegions),
          mitre_techniques: splitCsv(newMitre),
          attribution_confidence: Number(newConfidence),
          epistemic_label: newEpistemic,
          classification: newTlp,
          description: newDesc.trim() || null,
          is_shared: isAdmin && newShared,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const created = body as ThreatActorItem;
      if (!isMountedRef.current) return;
      setNewName("");
      setNewAliases("");
      setNewOrigin("");
      setNewSectors("");
      setNewRegions("");
      setNewMitre("");
      setNewDesc("");
      setSelectedId(created.id);
      setNotice(`Created threat actor profile '${created.name}'.`);
      await loadActors();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to create threat actor.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleAddEvidence = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedId || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    const targetPayload: Record<string, string> = {};
    if (evType === "ioc_link") targetPayload.ioc_id = evTargetId.trim();
    if (evType === "intel_item") targetPayload.intelligence_item_id = evTargetId.trim();
    if (evType === "certin_advisory") targetPayload.certin_advisory_id = evTargetId.trim();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/threat-actors/${selectedId}/evidence`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          evidence_type: evType,
          ...targetPayload,
          source_name: evSourceName,
          source_reference_url: evSourceUrl.trim() || null,
          summary: evSummary,
          confidence: Number(evConfidence),
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setEvTargetId("");
      setEvSourceName("");
      setEvSourceUrl("");
      setEvSummary("");
      setNotice("Attribution evidence linked cleanly.");
      await Promise.all([loadDetail(selectedId), loadActors()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to attach evidence.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDeleteEvidence = async (evidenceId: string) => {
    if (!selectedId || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/threat-actors/${selectedId}/evidence/${evidenceId}`,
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
      setNotice("Attribution evidence removed.");
      await Promise.all([loadDetail(selectedId), loadActors()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete evidence.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="actors-heading">
      <div className="status-header">
        <div>
          <h2 id="actors-heading" className="panel-title">
            Threat Actor Intelligence (M24)
          </h2>
          <p className="panel-subtitle">
            Hybrid shared &amp; org-private adversary profiles with provenance-backed attribution
            evidence, MITRE ATT&amp;CK mappings, and strict no-leak scoping.
          </p>
        </div>
        {currentUser && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadActors()}
            disabled={loading || busy}
          >
            {loading ? "Loading..." : "Refresh"}
          </button>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to browse threat actor profiles.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Threat Actor Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Threat actor summary counts">
            <div className="meta-item">
              <dt>Total Actors</dt>
              <dd>{total}</dd>
            </div>
            <div className="meta-item">
              <dt>Active</dt>
              <dd>{facets.by_status.active ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Nation-State</dt>
              <dd>{facets.by_actor_type.nation_state ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Cybercrime</dt>
              <dd>{facets.by_actor_type.cybercrime ?? 0}</dd>
            </div>
            <div className="meta-item">
              <dt>Evidence Links</dt>
              <dd>{facets.total_evidence_links}</dd>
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
                placeholder="Name, alias, sector, origin..."
              />
            </label>
            <label className="form-field">
              <span>Actor Type</span>
              <select
                className="filter-input"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as "" | ActorType)}
              >
                <option value="">All types</option>
                <option value="nation_state">nation_state</option>
                <option value="cybercrime">cybercrime</option>
                <option value="hacktivist">hacktivist</option>
                <option value="insider">insider</option>
                <option value="unknown">unknown</option>
              </select>
            </label>
            <label className="form-field">
              <span>Motivation</span>
              <select
                className="filter-input"
                value={motivationFilter}
                onChange={(e) => setMotivationFilter(e.target.value as "" | PrimaryMotivation)}
              >
                <option value="">All motivations</option>
                <option value="espionage">espionage</option>
                <option value="financial">financial</option>
                <option value="sabotage">sabotage</option>
                <option value="ideology">ideology</option>
                <option value="notoriety">notoriety</option>
                <option value="unknown">unknown</option>
              </select>
            </label>
            <label className="form-field">
              <span>Activity Status</span>
              <select
                className="filter-input"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "" | ActivityStatus)}
              >
                <option value="">All statuses</option>
                <option value="active">active</option>
                <option value="dormant">dormant</option>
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
                placeholder="South Asia, India..."
              />
            </label>
            <label className="form-field">
              <span>MITRE Technique</span>
              <input
                type="text"
                className="filter-input"
                value={mitreFilter}
                onChange={(e) => setMitreFilter(e.target.value)}
                placeholder="T1566.001"
              />
            </label>
          </div>

          {canManage && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleCreateActor(e)}>
              <h3 className="sub-card-title">Create Threat Actor Profile</h3>
              <div className="filter-row">
                <label className="form-field">
                  <span>Actor Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="APT-Example"
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Aliases (comma-separated)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newAliases}
                    onChange={(e) => setNewAliases(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Actor Type</span>
                  <select
                    className="filter-input"
                    value={newType}
                    onChange={(e) => setNewType(e.target.value as ActorType)}
                  >
                    <option value="nation_state">nation_state</option>
                    <option value="cybercrime">cybercrime</option>
                    <option value="hacktivist">hacktivist</option>
                    <option value="insider">insider</option>
                    <option value="unknown">unknown</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Motivation</span>
                  <select
                    className="filter-input"
                    value={newMotivation}
                    onChange={(e) => setNewMotivation(e.target.value as PrimaryMotivation)}
                  >
                    <option value="espionage">espionage</option>
                    <option value="financial">financial</option>
                    <option value="sabotage">sabotage</option>
                    <option value="ideology">ideology</option>
                    <option value="notoriety">notoriety</option>
                    <option value="unknown">unknown</option>
                  </select>
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Activity Status</span>
                  <select
                    className="filter-input"
                    value={newStatus}
                    onChange={(e) => setNewStatus(e.target.value as ActivityStatus)}
                  >
                    <option value="active">active</option>
                    <option value="dormant">dormant</option>
                    <option value="historic">historic</option>
                    <option value="unknown">unknown</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Suspected Origin</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newOrigin}
                    onChange={(e) => setNewOrigin(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Target Sectors (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newSectors}
                    onChange={(e) => setNewSectors(e.target.value)}
                    placeholder="Energy, Finance"
                  />
                </label>
                <label className="form-field">
                  <span>Target Regions (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newRegions}
                    onChange={(e) => setNewRegions(e.target.value)}
                    placeholder="India, APAC"
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>MITRE Techniques (CSV)</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={newMitre}
                    onChange={(e) => setNewMitre(e.target.value)}
                    placeholder="T1566.001, T1059"
                  />
                </label>
                <label className="form-field">
                  <span>Attribution Confidence (0–100)</span>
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
                    Shared global profile (admin only)
                  </label>
                )}
                <button type="submit" className="action-btn" disabled={busy}>
                  Create Actor Profile
                </button>
              </div>
            </form>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Adversary Directory</h3>
            {actors.length === 0 ? (
              <p className="muted-line">No threat actor profiles match the current filters.</p>
            ) : (
              <ul className="revision-list">
                {actors.map((a) => (
                  <li key={a.id} className="revision-item">
                    <div className="revision-top">
                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        onClick={() => setSelectedId(a.id)}
                      >
                        {a.name}
                      </button>
                      <span className="tiny-pill">{a.actor_type}</span>
                      <span className="tiny-pill tiny-pill-muted">{a.primary_motivation}</span>
                      <span className="tiny-pill tiny-pill-muted">{a.activity_status}</span>
                      <span className="tiny-pill tiny-pill-muted">
                        confidence: {a.attribution_confidence}%
                      </span>
                      <span className="tiny-pill tiny-pill-muted">
                        {a.is_shared ? "Shared" : "Org-Private"}
                      </span>
                      <span className="tiny-pill tiny-pill-muted">
                        evidence: {a.evidence_count}
                      </span>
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
                  Attribution Evidence Ledger — {detail.name}
                </h3>
                <div className="action-row">
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => {
                      globalThis.location.hash = `#/reports?context=threat_actor&id=${encodeURIComponent(detail.id)}`;
                    }}
                  >
                    Draft Report
                  </button>
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => {
                      globalThis.location.hash = `#/hunting-room?seed_type=threat_actor&seed_id=${encodeURIComponent(detail.id)}`;
                    }}
                  >
                    Open in Hunting Room
                  </button>
                </div>
              </div>
              <div className="flag-row">
                <span className="epistemic-badge epistemic-claim">{detail.epistemic_label}</span>
                <span className="tiny-pill tiny-pill-muted">
                  confidence: {detail.attribution_confidence}%
                </span>
                <span className="tiny-pill tiny-pill-muted">{detail.classification}</span>
                {detail.aliases.map((al) => (
                  <span key={al} className="tiny-pill tiny-pill-muted">
                    aka: {al}
                  </span>
                ))}
                {detail.mitre_techniques.map((tech) => (
                  <span key={tech} className="tiny-pill">
                    {tech}
                  </span>
                ))}
              </div>

              {detail.description && <p className="revision-desc">{detail.description}</p>}

              {!detail.has_attribution_evidence && detail.attribution_limitation_notice && (
                <div className="error-box" role="status" aria-label="Attribution Warning">
                  <strong>Attribution Limitation:</strong> {detail.attribution_limitation_notice}
                </div>
              )}

              {canManage && (
                <form className="auth-form" onSubmit={(e) => void handleAddEvidence(e)}>
                  <h4>Attach Attribution Evidence</h4>
                  <div className="filter-row">
                    <label className="form-field">
                      <span>Evidence Type</span>
                      <select
                        className="filter-input"
                        value={evType}
                        onChange={(e) => setEvType(e.target.value as EvidenceType)}
                      >
                        <option value="external_report">external_report</option>
                        <option value="analyst_note">analyst_note</option>
                        <option value="ioc_link">ioc_link</option>
                        <option value="intel_item">intel_item</option>
                        <option value="certin_advisory">certin_advisory</option>
                      </select>
                    </label>
                    {(evType === "ioc_link" ||
                      evType === "intel_item" ||
                      evType === "certin_advisory") && (
                      <label className="form-field">
                        <span>Target Record UUID</span>
                        <input
                          type="text"
                          className="filter-input"
                          value={evTargetId}
                          onChange={(e) => setEvTargetId(e.target.value)}
                          required
                        />
                      </label>
                    )}
                    <label className="form-field">
                      <span>Source Name</span>
                      <input
                        type="text"
                        className="filter-input"
                        value={evSourceName}
                        onChange={(e) => setEvSourceName(e.target.value)}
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
                        value={evConfidence}
                        onChange={(e) => setEvConfidence(e.target.value)}
                        required
                      />
                    </label>
                  </div>
                  <div className="filter-row">
                    <label className="form-field">
                      <span>Reference URL (optional)</span>
                      <input
                        type="url"
                        className="filter-input"
                        value={evSourceUrl}
                        onChange={(e) => setEvSourceUrl(e.target.value)}
                        placeholder="https://report.example.org/apt"
                      />
                    </label>
                    <label className="form-field">
                      <span>Summary</span>
                      <input
                        type="text"
                        className="filter-input"
                        value={evSummary}
                        onChange={(e) => setEvSummary(e.target.value)}
                        required
                      />
                    </label>
                  </div>
                  <div className="action-row">
                    <button type="submit" className="action-btn" disabled={busy}>
                      Attach Evidence
                    </button>
                  </div>
                </form>
              )}

              {detail.evidence.length === 0 ? (
                <p className="muted-line">No attribution evidence records attached.</p>
              ) : (
                <ul className="revision-list">
                  {detail.evidence.map((ev) => {
                    const safeUrl = safeExternalUrl(ev.source_reference_url);
                    return (
                      <li key={ev.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">{ev.evidence_type}</span>
                          <span className="tiny-pill tiny-pill-muted">{ev.source_name}</span>
                          <span className="tiny-pill tiny-pill-muted">
                            confidence: {ev.confidence}%
                          </span>
                          <span className="epistemic-badge epistemic-claim">
                            {ev.epistemic_label}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">
                            {ev.organization_id ? "Org-Private" : "Shared"}
                          </span>
                        </div>
                        {ev.linked_defanged_value && (
                          <div className="revision-meta">
                            Linked IOC: <code className="mono-strong">{ev.linked_defanged_value}</code>
                          </div>
                        )}
                        {!ev.linked_defanged_value && ev.linked_label && (
                          <div className="revision-meta">Linked: {ev.linked_label}</div>
                        )}
                        <div className="revision-desc">{ev.summary}</div>
                        <div className="action-row">
                          {safeUrl && (
                            <a href={safeUrl} target="_blank" rel="noopener noreferrer">
                              Source Report
                            </a>
                          )}
                          {canManage && (isAdmin || ev.organization_id !== null) && (
                            <button
                              type="button"
                              className="action-btn action-btn-secondary"
                              onClick={() => void handleDeleteEvidence(ev.id)}
                              disabled={busy}
                            >
                              Delete Evidence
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
          contextKey="actors::workbench"
          contextLabel="Threat Actor Analysis"
          compact={true}
          onSendToReport={() => {
            globalThis.location.hash = "#/reports";
          }}
        />
      </div>
    </section>
  );
}
