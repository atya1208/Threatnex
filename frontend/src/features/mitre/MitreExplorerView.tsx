import { useCallback, useEffect, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { EpistemicBadge } from "../../components/ui/Badge";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface MatrixTechniqueItem {
  technique_id: string;
  parent_technique_id: string | null;
  is_subtechnique: boolean;
  name: string;
  platforms: string[];
  is_deprecated: boolean;
  is_revoked: boolean;
  catalog_source: string;
  explicit_mapping_count: number;
  entity_array_count: number;
  total_coverage_count: number;
}

interface MatrixTacticColumn {
  tactic_id: string;
  name: string;
  short_name: string;
  description: string | null;
  display_order: number;
  techniques: MatrixTechniqueItem[];
}

interface MitreMatrixData {
  domain: string;
  attack_version: string;
  catalog_scope: string;
  scope_note: string;
  tactics: MatrixTacticColumn[];
  total_techniques: number;
  total_mapped_techniques: number;
  platforms_available: string[];
}

interface MitreMappingItem {
  id: string;
  is_shared: boolean;
  technique_id: string;
  tactic_id: string | null;
  entity_type: string;
  target_id: string | null;
  target_label: string | null;
  target_defanged_value: string | null;
  source_record_present: boolean;
  source_name: string;
  source_reference_url: string | null;
  evidence_summary: string;
  confidence: number;
  epistemic_label: string;
  observed_at: string | null;
  created_at: string;
}

interface TechniqueDetail {
  technique_id: string;
  parent_technique_id: string | null;
  is_subtechnique: boolean;
  domain: string;
  name: string;
  tactic_ids: string[];
  platforms: string[];
  description: string | null;
  detection_guidance: string | null;
  attack_version: string;
  catalog_source: string;
  reference_url: string | null;
  subtechniques: MatrixTechniqueItem[];
  mappings: MitreMappingItem[];
  entity_array_refs: Array<{
    entity_type: string;
    entity_id: string;
    label: string;
    source_name: string;
  }>;
}

interface MitreExplorerViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function safeExternalUrl(raw: string | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function MitreExplorerView({ currentUser, csrfToken }: MitreExplorerViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [matrix, setMatrix] = useState<MitreMatrixData | null>(null);
  const [selectedTechId, setSelectedTechId] = useState("");
  const [detail, setDetail] = useState<TechniqueDetail | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [platform, setPlatform] = useState("");
  const [includeSubtechniques, setIncludeSubtechniques] = useState(true);
  const [mappedOnly, setMappedOnly] = useState(false);

  // Mapping form
  const [entityType, setEntityType] = useState("threat_actor");
  const [targetId, setTargetId] = useState("");
  const [sourceName, setSourceName] = useState("");
  const [sourceRefUrl, setSourceRefUrl] = useState("");
  const [evidenceSummary, setEvidenceSummary] = useState("");
  const [confidence, setConfidence] = useState("60");
  const [epistemicLabel, setEpistemicLabel] = useState("analyst_assessment");

  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [dryRunImport, setDryRunImport] = useState(false);
  const [importSummary, setImportSummary] = useState<{
    dry_run?: boolean;
    attack_version?: string;
    tactics_created?: number;
    tactics_updated?: number;
    techniques_created?: number;
    techniques_updated?: number;
    subtechniques_created?: number;
    subtechniques_updated?: number;
    duplicate_objects?: number;
    older_version_skipped?: number;
    unchanged_objects?: number;
    revoked_count?: number;
    deprecated_count?: number;
    relationships_valid?: number;
    relationships_missing_target?: number;
    duplicate_relationships?: number;
    unsupported_object_counts?: Record<string, number>;
    failed_objects?: string[];
  } | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadMatrix = useCallback(async () => {
    if (!currentUser) return;
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    const params = new URLSearchParams();
    if (platform) params.set("platform", platform);
    if (search.trim()) params.set("search", search.trim());
    params.set("include_subtechniques", String(includeSubtechniques));
    params.set("mapped_only", String(mappedOnly));
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/mitre/matrix?${params.toString()}`, {
        credentials: "include",
      });
      if (!resp.ok) throw new Error(`Failed to load ATT&CK matrix (HTTP ${resp.status}).`);
      const data = (await resp.json()) as MitreMatrixData;
      if (!isMountedRef.current) return;
      setMatrix(data);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to load ATT&CK matrix.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, platform, search, includeSubtechniques, mappedOnly]);

  const loadTechniqueDetail = useCallback(
    async (techId: string) => {
      if (!currentUser || !techId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(
          `${apiBaseUrl}/mitre/techniques/${encodeURIComponent(techId)}`,
          { credentials: "include" }
        );
        if (!resp.ok) throw new Error(`Failed to load technique ${techId} (HTTP ${resp.status}).`);
        const data = (await resp.json()) as TechniqueDetail;
        if (!isMountedRef.current) return;
        setDetail(data);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setDetail(null);
        setErrorMessage(err instanceof Error ? err.message : "Failed to load technique.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadMatrix();
  }, [loadMatrix]);

  useEffect(() => {
    if (selectedTechId) void loadTechniqueDetail(selectedTechId);
  }, [selectedTechId, loadTechniqueDetail]);

  const handleSeed = async () => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/mitre/catalog/seed`, {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      const body = (await resp.json().catch(() => null)) as {
        tactics_created?: number;
        techniques_created?: number;
        detail?: string;
      } | null;
      if (!resp.ok) throw new Error(body?.detail || `Seed failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(
        `Seeded ATT&CK v20.1 starter: ${body?.tactics_created ?? 0} tactics, ${body?.techniques_created ?? 0} techniques added.`
      );
      await loadMatrix();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Seed failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleImportStix = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    try {
      const rawText = await file.text();
      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      const { apiBaseUrl } = getFrontendEnv();
      const resp = await globalThis.fetch(`${apiBaseUrl}/mitre/catalog/import`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({
          bundle: parsed,
          domain: "enterprise",
          attack_version: "v20.1",
          dry_run: dryRunImport,
        }),
      });
      const body = (await resp.json().catch(() => null)) as {
        tactics_upserted?: number;
        techniques_upserted?: number;
        subtechniques_upserted?: number;
        dry_run?: boolean;
        attack_version?: string;
        tactics_created?: number;
        tactics_updated?: number;
        techniques_created?: number;
        techniques_updated?: number;
        subtechniques_created?: number;
        subtechniques_updated?: number;
        duplicate_objects?: number;
        older_version_skipped?: number;
        unchanged_objects?: number;
        revoked_count?: number;
        deprecated_count?: number;
        relationships_valid?: number;
        relationships_missing_target?: number;
        duplicate_relationships?: number;
        unsupported_object_counts?: Record<string, number>;
        failed_objects?: string[];
        detail?: string;
      } | null;
      if (!resp.ok) throw new Error(body?.detail || `STIX import failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setImportSummary(body);
      setNotice(
        `${body?.dry_run ? "Dry-run validated" : "Imported"} STIX bundle: ` +
          `${body?.tactics_upserted ?? 0} tactics, ` +
          `${body?.techniques_upserted ?? 0} techniques, ` +
          `${body?.subtechniques_upserted ?? 0} sub-techniques.`
      );
      if (!body?.dry_run) {
        await loadMatrix();
      }
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Invalid STIX JSON file.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleCreateMapping = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken || !selectedTechId) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/mitre/mappings`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({
          technique_id: selectedTechId,
          tactic_id: detail?.tactic_ids[0] ?? null,
          entity_type: entityType,
          target_id: targetId.trim() || null,
          source_name: sourceName.trim(),
          source_reference_url: sourceRefUrl.trim() || null,
          evidence_summary: evidenceSummary.trim(),
          confidence: Number(confidence),
          epistemic_label: epistemicLabel,
        }),
      });
      const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
      if (!resp.ok) throw new Error(body?.detail || `Mapping failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setSourceName("");
      setSourceRefUrl("");
      setEvidenceSummary("");
      setTargetId("");
      setNotice(`Attached evidence-backed mapping to ${selectedTechId}.`);
      await Promise.all([loadTechniqueDetail(selectedTechId), loadMatrix()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Mapping failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDeleteMapping = async (mappingId: string) => {
    if (!csrfToken || !selectedTechId) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/mitre/mappings/${mappingId}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok && resp.status !== 204) {
        throw new Error(`Delete mapping failed (HTTP ${resp.status}).`);
      }
      if (!isMountedRef.current) return;
      setNotice("Removed ATT&CK mapping.");
      await Promise.all([loadTechniqueDetail(selectedTechId), loadMatrix()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Delete failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="mitre-heading">
      <div className="status-header">
        <div>
          <h2 id="mitre-heading" className="panel-title">
            MITRE ATT&amp;CK Explorer (M28)
          </h2>
          <p className="panel-subtitle">
            Browse the 15 Enterprise ATT&amp;CK v20.1 tactics, inspect curated or locally imported
            STIX 2.1 techniques, and attach evidence-backed mappings across entities.
          </p>
        </div>
        {currentUser && isAdmin && (
          <div className="action-row">
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              disabled={busy}
              onClick={() => void handleSeed()}
            >
              Seed Starter Catalog
            </button>
            <label className="revision-meta" style={{ display: "inline-flex", gap: "0.35rem", alignItems: "center" }}>
              <input
                type="checkbox"
                checked={dryRunImport}
                onChange={(e) => setDryRunImport(e.target.checked)}
              />
              Dry-run only
            </label>
            <label className="action-btn action-btn-compact" style={{ cursor: "pointer" }}>
              Import Local STIX JSON
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleImportStix(e)}
                hidden
              />
            </label>
          </div>
        )}
      </div>

      {!currentUser && (
        <EmptyState
          title="Sign in required"
          description="Sign in to explore the MITRE ATT&CK matrix and mappings."
        />
      )}
      {errorMessage && <ErrorBanner message={errorMessage} onRetry={() => void loadMatrix()} />}
      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}
      {importSummary && (
        <section className="sub-card" aria-label="STIX import summary">
          <h3 className="sub-card-title">
            STIX Import Summary {importSummary.dry_run ? "(Dry-Run — No DB Writes)" : ""}
          </h3>
          <div className="meta-grid">
            <span>Created: {(importSummary.tactics_created ?? 0) + (importSummary.techniques_created ?? 0) + (importSummary.subtechniques_created ?? 0)}</span>
            <span>Updated: {(importSummary.tactics_updated ?? 0) + (importSummary.techniques_updated ?? 0) + (importSummary.subtechniques_updated ?? 0)}</span>
            <span>Unchanged: {importSummary.unchanged_objects ?? 0}</span>
            <span>Duplicates skipped: {importSummary.duplicate_objects ?? 0}</span>
            <span>Older version skipped: {importSummary.older_version_skipped ?? 0}</span>
            <span>Revoked: {importSummary.revoked_count ?? 0}</span>
            <span>Deprecated: {importSummary.deprecated_count ?? 0}</span>
            <span>Valid relationships: {importSummary.relationships_valid ?? 0}</span>
            <span>Missing rel targets: {importSummary.relationships_missing_target ?? 0}</span>
            <span>Duplicate rels: {importSummary.duplicate_relationships ?? 0}</span>
          </div>
          {importSummary.unsupported_object_counts &&
            Object.keys(importSummary.unsupported_object_counts).length > 0 && (
              <p className="revision-meta">
                Unsupported types reported:{" "}
                {Object.entries(importSummary.unsupported_object_counts)
                  .map(([k, v]) => `${k} (${v})`)
                  .join(", ")}
              </p>
            )}
          {importSummary.failed_objects && importSummary.failed_objects.length > 0 && (
            <ul className="revision-list">
              {importSummary.failed_objects.map((msg, i) => (
                <li key={i} className="revision-meta">
                  {msg}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {currentUser && (
        <>
          {matrix && (
            <div className="info-box" role="note" aria-label="Catalog scope">
              <strong>
                ATT&amp;CK {matrix.attack_version} · {matrix.tactics.length} Enterprise Tactics ·{" "}
                {matrix.catalog_scope === "stix_import"
                  ? "Imported STIX Bundle"
                  : "Curated Starter Subset"}
              </strong>{" "}
              ({matrix.total_techniques} techniques · {matrix.total_mapped_techniques} mapped) —{" "}
              {matrix.scope_note}
            </div>
          )}

          <div className="filter-row">
            <input
              type="text"
              className="filter-input"
              placeholder="Search ID, name, description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="filter-input"
              aria-label="Platform filter"
              value={platform}
              onChange={(e) => setPlatform(e.target.value)}
            >
              <option value="">All platforms</option>
              {(matrix?.platforms_available ?? []).map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <label className="tiny-pill tiny-pill-muted">
              <input
                type="checkbox"
                checked={includeSubtechniques}
                onChange={(e) => setIncludeSubtechniques(e.target.checked)}
              />{" "}
              Sub-techniques
            </label>
            <label className="tiny-pill tiny-pill-muted">
              <input
                type="checkbox"
                checked={mappedOnly}
                onChange={(e) => setMappedOnly(e.target.checked)}
              />{" "}
              Mapped only
            </label>
          </div>

          {loading && !matrix ? (
            <LoadingSkeleton rows={4} label="Loading ATT&CK matrix..." />
          ) : !matrix || matrix.tactics.length === 0 ? (
            <EmptyState
              title="ATT&CK catalog not seeded yet"
              description="Admins can click 'Seed Starter Catalog' or import an official STIX 2.1 Enterprise JSON bundle locally."
            />
          ) : (
            <div className="table-scroll" aria-label="Enterprise ATT&CK Matrix">
              <div style={{ display: "flex", gap: "0.5rem", minWidth: "max-content" }}>
                {matrix.tactics.map((tac) => (
                  <div
                    key={tac.tactic_id}
                    className="sub-card"
                    style={{ width: "12.5rem", flexShrink: 0 }}
                  >
                    <div className="revision-meta">{tac.tactic_id}</div>
                    <h3 className="sub-card-title">{tac.name}</h3>
                    <div className="auth-form">
                      {tac.techniques.map((tech) => {
                        const active = tech.technique_id === selectedTechId;
                        const heatBg =
                          tech.total_coverage_count >= 3
                            ? "rgba(239, 68, 68, 0.24)"
                            : tech.total_coverage_count >= 1
                              ? "rgba(56, 189, 248, 0.2)"
                              : undefined;
                        return (
                          <button
                            key={tech.technique_id}
                            type="button"
                            className={`action-btn action-btn-secondary action-btn-compact ${
                              active ? "action-btn-active" : ""
                            }`}
                            style={{
                              textAlign: "left",
                              justifyContent: "space-between",
                              background: active ? undefined : heatBg,
                            }}
                            onClick={() => setSelectedTechId(tech.technique_id)}
                          >
                            <span>
                              <strong>{tech.technique_id}</strong> {tech.name}
                            </span>
                            {tech.total_coverage_count > 0 && (
                              <span className="tiny-pill">{tech.total_coverage_count}</span>
                            )}
                          </button>
                        );
                      })}
                      {tac.techniques.length === 0 && (
                        <span className="revision-meta">No matches</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {detail && (
            <div className="sub-card" aria-label="Technique inspector">
              <div className="sub-card-header">
                <div>
                  <h3 className="sub-card-title">
                    {detail.technique_id} — {detail.name}
                  </h3>
                  <div className="flag-row">
                    {detail.tactic_ids.map((tid) => (
                      <span key={tid} className="tiny-pill">
                        {tid}
                      </span>
                    ))}
                    {detail.platforms.map((pl) => (
                      <span key={pl} className="tiny-pill tiny-pill-muted">
                        {pl}
                      </span>
                    ))}
                    <span className="tiny-pill tiny-pill-muted">{detail.catalog_source}</span>
                  </div>
                </div>
                {safeExternalUrl(detail.reference_url) && (
                  <a
                    href={safeExternalUrl(detail.reference_url) ?? "#"}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="action-btn action-btn-secondary action-btn-compact"
                  >
                    MITRE Reference
                  </a>
                )}
              </div>

              {detail.description && <p className="revision-desc">{detail.description}</p>}
              {detail.detection_guidance && (
                <div className="info-box">
                  <strong>Detection Guidance:</strong> {detail.detection_guidance}
                </div>
              )}

              <div>
                <h4 className="sub-card-title">
                  Cross-Referenced Entities ({detail.entity_array_refs.length})
                </h4>
                {detail.entity_array_refs.length === 0 ? (
                  <p className="muted-line">No M24/M25/M26/M16 records list this ID yet.</p>
                ) : (
                  <ul className="revision-list">
                    {detail.entity_array_refs.map((ref) => (
                      <li key={`${ref.entity_type}-${ref.entity_id}`} className="revision-meta">
                        <span className="tiny-pill tiny-pill-muted">{ref.entity_type}</span>{" "}
                        {ref.label} · {ref.source_name}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h4 className="sub-card-title">
                  Evidence-Backed Mappings ({detail.mappings.length})
                </h4>
                {detail.mappings.length === 0 ? (
                  <p className="muted-line">No explicit mappings attached yet.</p>
                ) : (
                  <ul className="revision-list">
                    {detail.mappings.map((m) => {
                      const href = safeExternalUrl(m.source_reference_url);
                      return (
                        <li key={m.id} className="revision-item">
                          <div className="revision-top">
                            <span className="tiny-pill">{m.entity_type}</span>
                            {m.target_defanged_value ? (
                              <code className="mono-strong">{m.target_defanged_value}</code>
                            ) : (
                              m.target_label && <strong>{m.target_label}</strong>
                            )}
                            <EpistemicBadge label={m.epistemic_label} />
                            <span className="tiny-pill tiny-pill-muted">conf {m.confidence}%</span>
                            {canManage && (!m.is_shared || isAdmin) && (
                              <button
                                type="button"
                                className="action-btn action-btn-secondary action-btn-compact"
                                disabled={busy}
                                onClick={() => void handleDeleteMapping(m.id)}
                              >
                                Delete
                              </button>
                            )}
                          </div>
                          <div className="revision-desc">{m.evidence_summary}</div>
                          <div className="revision-meta">
                            Source: {m.source_name}
                            {href && (
                              <>
                                {" · "}
                                <a href={href} target="_blank" rel="noopener noreferrer">
                                  Reference
                                </a>
                              </>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              {canManage && (
                <form
                  className="auth-form invite-block"
                  onSubmit={(e) => void handleCreateMapping(e)}
                >
                  <h4 className="sub-card-title">Attach Evidence-Backed Mapping</h4>
                  <div className="filter-row">
                    <select
                      className="filter-input"
                      aria-label="Entity type"
                      value={entityType}
                      onChange={(e) => setEntityType(e.target.value)}
                    >
                      <option value="threat_actor">threat_actor</option>
                      <option value="malware">malware</option>
                      <option value="campaign">campaign</option>
                      <option value="vulnerability">vulnerability</option>
                      <option value="ioc">ioc</option>
                      <option value="intel_item">intel_item</option>
                      <option value="certin_advisory">certin_advisory</option>
                      <option value="hunt_case">hunt_case</option>
                    </select>
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="Optional target UUID"
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                    />
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="Source name"
                      value={sourceName}
                      onChange={(e) => setSourceName(e.target.value)}
                      required
                    />
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="Source reference URL (optional)"
                      value={sourceRefUrl}
                      onChange={(e) => setSourceRefUrl(e.target.value)}
                    />
                  </div>
                  <div className="filter-row">
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="Evidence summary"
                      value={evidenceSummary}
                      onChange={(e) => setEvidenceSummary(e.target.value)}
                      required
                    />
                    <input
                      type="number"
                      className="filter-input"
                      min={0}
                      max={100}
                      value={confidence}
                      onChange={(e) => setConfidence(e.target.value)}
                    />
                    <select
                      className="filter-input"
                      value={epistemicLabel}
                      onChange={(e) => setEpistemicLabel(e.target.value)}
                    >
                      <option value="analyst_assessment">analyst_assessment</option>
                      <option value="source_claim">source_claim</option>
                      <option value="observed_fact">observed_fact</option>
                      <option value="hypothesis">hypothesis</option>
                    </select>
                    <button type="submit" className="action-btn action-btn-compact" disabled={busy}>
                      Save Mapping
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
