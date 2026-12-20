import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { EpistemicBadge } from "../../components/ui/Badge";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface ProvenanceRef {
  source_table: string;
  record_id?: string | null;
  source_name: string;
  reference_url?: string | null;
  observed_at?: string | null;
  epistemic_label?: string;
}

interface MatchReasons {
  direct_sources?: string[];
  shared_iocs_defanged?: string[];
  shared_cves?: string[];
  shared_mitre_ids?: string[];
  shared_intel_ids?: string[];
  shared_certin_ids?: string[];
  overlap_count?: number;
  limitations?: string | null;
  summary?: string | null;
}

interface EntityCorrelationItem {
  id: string;
  organization_id: string | null;
  is_shared: boolean;
  left_entity_type: string;
  right_entity_type: string;
  left_entity_key: string;
  right_entity_key: string;
  left_entity_id: string | null;
  right_entity_id: string | null;
  left_label_snapshot: string;
  right_label_snapshot: string;
  relation_type: string;
  correlation_score: number;
  match_reasons: MatchReasons;
  provenance_refs: ProvenanceRef[];
  review_status: string;
  epistemic_label: string;
  detector_version: string;
  reviewed_by_user_id: string | null;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
}

interface EntityCorrelationFacets {
  by_relation_type: Record<string, number>;
  by_review_status: Record<string, number>;
  total_direct: number;
  total_derived: number;
}

interface CorrelationListResponse {
  items: EntityCorrelationItem[];
  total: number;
  limit: number;
  offset: number;
  facets: EntityCorrelationFacets;
}

interface CorrelationRunItem {
  id: string;
  scope: string;
  status: string;
  entities_scanned: number;
  links_created: number;
  links_updated: number;
  direct_links_found: number;
  derived_links_found: number;
  duration_ms: number;
  error_message: string | null;
  started_at: string;
  finished_at: string | null;
}

interface NeighborhoodNode {
  entity_key: string;
  entity_type: string;
  entity_id: string | null;
  label: string;
  depth: number;
  is_root: boolean;
}

interface NeighborhoodEdge {
  id: string;
  source_key: string;
  target_key: string;
  relation_type: string;
  correlation_score: number;
  review_status: string;
  epistemic_label: string;
  is_hypothesis: boolean;
  is_shared: boolean;
}

interface NeighborhoodResponse {
  root_entity_key: string;
  depth: number;
  max_nodes: number;
  min_score: number;
  truncated: boolean;
  nodes: NeighborhoodNode[];
  edges: NeighborhoodEdge[];
}

interface ThreatCorrelationViewProps {
  currentUser: AuthUser;
  csrfToken: string | null;
  onNavigateHunting?: () => void;
}

const ENTITY_TYPES = [
  "ioc",
  "threat_actor",
  "malware",
  "campaign",
  "vulnerability",
  "certin_advisory",
  "intel_item",
  "mitre_technique",
] as const;

const RELATION_TYPES = [
  "direct_evidence",
  "shared_ioc",
  "shared_cve",
  "shared_mitre_overlap",
  "shared_intel_item",
  "shared_certin_advisory",
  "co_referenced",
  "analyst_linked",
] as const;

function safeHttpUrl(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    return trimmed;
  }
  return null;
}

export function ThreatCorrelationView({
  currentUser,
  csrfToken,
  onNavigateHunting,
}: ThreatCorrelationViewProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";
  const isAdmin = currentUser.role === "admin";

  const [tab, setTab] = useState<"ledger" | "graph">("ledger");
  const [items, setItems] = useState<EntityCorrelationItem[]>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<EntityCorrelationFacets>({
    by_relation_type: {},
    by_review_status: {},
    total_direct: 0,
    total_derived: 0,
  });
  const [runs, setRuns] = useState<CorrelationRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [entityTypeFilter, setEntityTypeFilter] = useState("");
  const [relationTypeFilter, setRelationTypeFilter] = useState("");
  const [reviewStatusFilter, setReviewStatusFilter] = useState("");
  const [minScoreFilter, setMinScoreFilter] = useState("0");
  const [searchFilter, setSearchFilter] = useState("");

  // Manual link form
  const [showManualForm, setShowManualForm] = useState(false);
  const [leftType, setLeftType] = useState<string>("threat_actor");
  const [leftTarget, setLeftTarget] = useState("");
  const [rightType, setRightType] = useState<string>("malware");
  const [rightTarget, setRightTarget] = useState("");
  const [manualSource, setManualSource] = useState("");
  const [manualSummary, setManualSummary] = useState("");
  const [manualRefUrl, setManualRefUrl] = useState("");
  const [manualScore, setManualScore] = useState("0.85");
  const [manualShared, setManualShared] = useState(false);

  // Neighborhood graph state
  const [rootKey, setRootKey] = useState("");
  const [graphDepth, setGraphDepth] = useState<1 | 2>(1);
  const [graphMinScore, setGraphMinScore] = useState("0");
  const [graph, setGraph] = useState<NeighborhoodResponse | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (entityTypeFilter) qs.set("entity_type", entityTypeFilter);
      if (relationTypeFilter) qs.set("relation_type", relationTypeFilter);
      if (reviewStatusFilter) qs.set("review_status", reviewStatusFilter);
      if (Number(minScoreFilter) > 0) qs.set("min_score", minScoreFilter);
      if (searchFilter.trim()) qs.set("search", searchFilter.trim());
      qs.set("limit", "50");

      const [corrRes, runsRes] = await Promise.all([
        fetch(`${apiBase}/api/v1/threat-correlation?${qs.toString()}`, {
          credentials: "include",
        }),
        fetch(`${apiBase}/api/v1/threat-correlation/runs?limit=10`, {
          credentials: "include",
        }),
      ]);
      if (!corrRes.ok) {
        const body = (await corrRes.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Failed to load correlations (HTTP ${corrRes.status}).`);
      }
      const data = (await corrRes.json()) as CorrelationListResponse;
      setItems(data.items);
      setTotal(data.total);
      setFacets(data.facets);
      if (runsRes.ok) {
        const runData = (await runsRes.json()) as CorrelationRunItem[];
        setRuns(runData);
      }
      if (!rootKey && data.items.length > 0) {
        setRootKey(data.items[0].left_entity_key);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load threat correlations.");
    } finally {
      setLoading(false);
    }
  }, [
    apiBase,
    entityTypeFilter,
    relationTypeFilter,
    reviewStatusFilter,
    minScoreFilter,
    searchFilter,
    rootKey,
  ]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const loadNeighborhood = useCallback(
    async (targetKey: string) => {
      const cleaned = targetKey.trim();
      if (!cleaned) return;
      setGraphLoading(true);
      setError(null);
      try {
        const qs = new URLSearchParams({
          entity_key: cleaned,
          depth: String(graphDepth),
          max_nodes: "50",
          min_score: graphMinScore,
        });
        const res = await fetch(`${apiBase}/api/v1/threat-correlation/neighborhood?${qs}`, {
          credentials: "include",
        });
        if (!res.ok) {
          const body = (await res.json().catch(() => null)) as { detail?: string } | null;
          throw new Error(body?.detail ?? `Neighborhood lookup failed (HTTP ${res.status}).`);
        }
        setGraph((await res.json()) as NeighborhoodResponse);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Neighborhood lookup failed.");
      } finally {
        setGraphLoading(false);
      }
    },
    [apiBase, graphDepth, graphMinScore]
  );

  useEffect(() => {
    if (tab === "graph" && rootKey.trim()) {
      void loadNeighborhood(rootKey);
    }
  }, [tab, rootKey, loadNeighborhood]);

  const handleRun = async (scope: "org" | "all") => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/threat-correlation/run`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ scope }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Correlation run failed (HTTP ${res.status}).`);
      }
      const run = (await res.json()) as CorrelationRunItem;
      setNotice(
        `Correlation run (${run.scope}) complete: ${run.entities_scanned} entities scanned, ` +
          `${run.links_created} created, ${run.links_updated} updated.`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Correlation run failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleReview = async (id: string, reviewStatus: "confirmed" | "dismissed") => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/threat-correlation/${id}/review`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ review_status: reviewStatus }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Review failed (HTTP ${res.status}).`);
      }
      setNotice(`Correlation marked ${reviewStatus}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Review update failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleEscalate = async (id: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/threat-correlation/${id}/escalate-to-hunt`, {
        method: "POST",
        credentials: "include",
        headers: {
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Escalation failed (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as { hunt_case_id: string; case_code: string };
      setNotice(`Escalated to hunt case ${data.case_code}.`);
      if (onNavigateHunting) {
        onNavigateHunting();
      } else {
        globalThis.location.hash = "#/hunting-room";
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Escalation failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleManualSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/threat-correlation/manual`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          left_entity_type: leftType,
          left_target: leftTarget.trim(),
          right_entity_type: rightType,
          right_target: rightTarget.trim(),
          source_name: manualSource.trim(),
          summary: manualSummary.trim(),
          reference_url: manualRefUrl.trim() || null,
          correlation_score: Number(manualScore),
          epistemic_label: "analyst_assessment",
          is_shared: isAdmin ? manualShared : false,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Manual link failed (HTTP ${res.status}).`);
      }
      setLeftTarget("");
      setRightTarget("");
      setManualSource("");
      setManualSummary("");
      setManualRefUrl("");
      setManualShared(false);
      setShowManualForm(false);
      setNotice("Manual correlation link created.");
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Manual link creation failed.");
    } finally {
      setBusy(false);
    }
  };

  // Pure radial SVG layout (no Neo4j / Cytoscape)
  const layoutNodes = useMemo(() => {
    if (!graph) return new Map<string, { x: number; y: number; node: NeighborhoodNode }>();
    const map = new Map<string, { x: number; y: number; node: NeighborhoodNode }>();
    const cx = 380;
    const cy = 240;
    const depth1 = graph.nodes.filter((n) => n.depth === 1);
    const depth2 = graph.nodes.filter((n) => n.depth === 2);

    for (const n of graph.nodes) {
      if (n.is_root || n.depth === 0) {
        map.set(n.entity_key, { x: cx, y: cy, node: n });
      }
    }
    depth1.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(depth1.length, 1) - Math.PI / 2;
      map.set(n.entity_key, {
        x: cx + Math.cos(angle) * 130,
        y: cy + Math.sin(angle) * 115,
        node: n,
      });
    });
    depth2.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(depth2.length, 1) - Math.PI / 2;
      map.set(n.entity_key, {
        x: cx + Math.cos(angle) * 245,
        y: cy + Math.sin(angle) * 195,
        node: n,
      });
    });
    return map;
  }, [graph]);

  const confirmedCount = facets.by_review_status.confirmed ?? 0;
  const dismissedCount = facets.by_review_status.dismissed ?? 0;
  const totalAll = facets.total_direct + facets.total_derived;

  const knownKeys = useMemo(() => {
    const s = new Set<string>();
    for (const item of items) {
      s.add(item.left_entity_key);
      s.add(item.right_entity_key);
    }
    return Array.from(s).sort();
  }, [items]);

  return (
    <section className="panel" aria-label="Threat Correlation Engine">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Threat Correlation Engine (M29)</h2>
          <p className="panel-subtitle">
            Cross-entity provenance links and derived hypothesis overlaps across IOCs, actors,
            malware, campaigns, CVEs, advisories, intel items, and ATT&amp;CK techniques.
          </p>
        </div>
        {canMutate && (
          <div className="action-row">
            <button
              type="button"
              className="action-btn"
              disabled={busy}
              onClick={() => void handleRun("org")}
            >
              Run Cross-Entity Correlation
            </button>
            {isAdmin && (
              <button
                type="button"
                className="action-btn action-btn-secondary"
                disabled={busy}
                onClick={() => void handleRun("all")}
              >
                Run Shared (All)
              </button>
            )}
          </div>
        )}
      </div>

      <div className="status-card" role="note" aria-label="Hypothesis notice">
        <strong>Analytical Hypothesis Notice:</strong> Derived overlaps (shared IOC, CVE,
        advisory, or ATT&amp;CK techniques) represent analytical hypotheses and do not prove
        attribution or causation.
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadData()} />}
      {notice && (
        <div className="status-card" role="status">
          {notice}
        </div>
      )}

      <div className="meta-grid" aria-label="Correlation summary KPIs">
        <div className="meta-item">
          <dt>Total Entity Links</dt>
          <dd>{totalAll}</dd>
        </div>
        <div className="meta-item">
          <dt>Direct Evidence</dt>
          <dd>{facets.total_direct}</dd>
        </div>
        <div className="meta-item">
          <dt>Derived Overlaps</dt>
          <dd>{facets.total_derived}</dd>
        </div>
        <div className="meta-item">
          <dt>Confirmed</dt>
          <dd>{confirmedCount}</dd>
        </div>
        <div className="meta-item">
          <dt>Dismissed</dt>
          <dd>{dismissedCount}</dd>
        </div>
      </div>

      <div className="action-row" role="tablist" aria-label="Correlation views">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "ledger"}
          className={`action-btn ${tab === "ledger" ? "" : "action-btn-secondary"}`}
          onClick={() => setTab("ledger")}
        >
          Correlation Ledger ({total})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "graph"}
          className={`action-btn ${tab === "graph" ? "" : "action-btn-secondary"}`}
          onClick={() => setTab("graph")}
        >
          Neighborhood Explorer (SVG)
        </button>
        {canMutate && tab === "ledger" && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => setShowManualForm((prev) => !prev)}
          >
            {showManualForm ? "Close Manual Link" : "Manual Entity Link"}
          </button>
        )}
      </div>

      {showManualForm && canMutate && tab === "ledger" && (
        <form className="sub-card" onSubmit={(e) => void handleManualSubmit(e)}>
          <h3 className="sub-card-title">Create Manual Entity Link</h3>
          <div className="meta-grid">
            <label>
              Left Type
              <select value={leftType} onChange={(e) => setLeftType(e.target.value)}>
                {ENTITY_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Left UUID or Technique ID
              <input
                type="text"
                required
                value={leftTarget}
                onChange={(e) => setLeftTarget(e.target.value)}
                placeholder="UUID or T1059"
              />
            </label>
            <label>
              Right Type
              <select value={rightType} onChange={(e) => setRightType(e.target.value)}>
                {ENTITY_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Right UUID or Technique ID
              <input
                type="text"
                required
                value={rightTarget}
                onChange={(e) => setRightTarget(e.target.value)}
                placeholder="UUID or T1566"
              />
            </label>
            <label>
              Source Name
              <input
                type="text"
                required
                value={manualSource}
                onChange={(e) => setManualSource(e.target.value)}
                placeholder="CERT-In Advisory / Analyst Note"
              />
            </label>
            <label>
              Reference URL (optional)
              <input
                type="url"
                value={manualRefUrl}
                onChange={(e) => setManualRefUrl(e.target.value)}
                placeholder="https://..."
              />
            </label>
            <label>
              Score (0.0–1.0)
              <input
                type="number"
                min="0"
                max="1"
                step="0.05"
                value={manualScore}
                onChange={(e) => setManualScore(e.target.value)}
              />
            </label>
            {isAdmin && (
              <label>
                <input
                  type="checkbox"
                  checked={manualShared}
                  onChange={(e) => setManualShared(e.target.checked)}
                />{" "}
                Shared (non-IOC only)
              </label>
            )}
          </div>
          <label>
            Evidence Summary
            <textarea
              required
              rows={2}
              value={manualSummary}
              onChange={(e) => setManualSummary(e.target.value)}
              placeholder="Explain the provenance linking both entities..."
            />
          </label>
          <div className="action-row">
            <button type="submit" className="action-btn" disabled={busy}>
              Save Manual Link
            </button>
          </div>
        </form>
      )}

      {tab === "ledger" && (
        <>
          <div className="meta-grid" aria-label="Correlation filters">
            <label>
              Entity Type
              <select
                value={entityTypeFilter}
                onChange={(e) => setEntityTypeFilter(e.target.value)}
              >
                <option value="">All types</option>
                {ENTITY_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Relation Type
              <select
                value={relationTypeFilter}
                onChange={(e) => setRelationTypeFilter(e.target.value)}
              >
                <option value="">All relations</option>
                {RELATION_TYPES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Review Status
              <select
                value={reviewStatusFilter}
                onChange={(e) => setReviewStatusFilter(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="auto_detected">auto_detected</option>
                <option value="confirmed">confirmed</option>
                <option value="dismissed">dismissed</option>
              </select>
            </label>
            <label>
              Min Score
              <select value={minScoreFilter} onChange={(e) => setMinScoreFilter(e.target.value)}>
                <option value="0">Any (0%+)</option>
                <option value="0.5">50%+</option>
                <option value="0.7">70%+</option>
                <option value="0.85">85%+</option>
              </select>
            </label>
            <label>
              Search
              <input
                type="search"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Label or entity key..."
              />
            </label>
          </div>

          {loading ? (
            <LoadingSkeleton label="Loading cross-entity correlations..." />
          ) : items.length === 0 ? (
            <EmptyState
              title="No entity correlations yet"
              description="Run Cross-Entity Correlation to mirror explicit M24–M28 links and detect shared overlaps."
            />
          ) : (
            <div className="stack-list">
              {items.map((item) => {
                const isDirect =
                  item.relation_type === "direct_evidence" ||
                  item.relation_type === "analyst_linked";
                const mr = item.match_reasons ?? {};
                return (
                  <article key={item.id} className="sub-card">
                    <div className="sub-card-header">
                      <div className="action-row">
                        <span className="tiny-pill">{item.relation_type}</span>
                        <span className="tiny-pill tiny-pill-muted">
                          {Math.round(item.correlation_score * 100)}%
                        </span>
                        <span className="tiny-pill tiny-pill-muted">{item.review_status}</span>
                        <EpistemicBadge label={item.epistemic_label} />
                        {item.is_shared && <span className="tiny-pill">shared</span>}
                      </div>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => {
                          setRootKey(item.left_entity_key);
                          setTab("graph");
                        }}
                      >
                        Explore Graph
                      </button>
                    </div>

                    <div className="meta-grid">
                      <div className="meta-item">
                        <dt>{item.left_entity_type}</dt>
                        <dd>
                          {item.left_entity_type === "ioc" ? (
                            <code>{item.left_label_snapshot}</code>
                          ) : (
                            <span>{item.left_label_snapshot}</span>
                          )}
                        </dd>
                      </div>
                      <div className="meta-item">
                        <dt>{item.right_entity_type}</dt>
                        <dd>
                          {item.right_entity_type === "ioc" ? (
                            <code>{item.right_label_snapshot}</code>
                          ) : (
                            <span>{item.right_label_snapshot}</span>
                          )}
                        </dd>
                      </div>
                    </div>

                    {(mr.shared_iocs_defanged?.length ?? 0) > 0 && (
                      <p className="revision-meta">
                        Shared IOCs:{" "}
                        {mr.shared_iocs_defanged!.map((ioc, i) => (
                          <code key={`${item.id}-ioc-${i}`} style={{ marginRight: "0.4rem" }}>
                            {ioc}
                          </code>
                        ))}
                      </p>
                    )}
                    {(mr.shared_cves?.length ?? 0) > 0 && (
                      <p className="revision-meta">Shared CVEs: {mr.shared_cves!.join(", ")}</p>
                    )}
                    {(mr.shared_mitre_ids?.length ?? 0) > 0 && (
                      <p className="revision-meta">
                        Shared ATT&amp;CK: {mr.shared_mitre_ids!.join(", ")}
                      </p>
                    )}
                    {(mr.direct_sources?.length ?? 0) > 0 && (
                      <p className="revision-meta">
                        Direct Evidence: {mr.direct_sources!.join(" · ")}
                      </p>
                    )}
                    {!isDirect && mr.limitations && (
                      <p className="muted-line">{mr.limitations}</p>
                    )}

                    {item.provenance_refs.length > 0 && (
                      <ul className="revision-list">
                        {item.provenance_refs.map((pref, idx) => {
                          const href = safeHttpUrl(pref.reference_url);
                          return (
                            <li key={`${item.id}-prov-${idx}`} className="revision-meta">
                              {pref.source_table}: {pref.source_name}
                              {href && (
                                <>
                                  {" "}
                                  <a href={href} target="_blank" rel="noopener noreferrer">
                                    Reference
                                  </a>
                                </>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    )}

                    {canMutate && (
                      <div className="action-row">
                        <button
                          type="button"
                          className="action-btn action-btn-compact"
                          disabled={busy || (item.is_shared && !isAdmin)}
                          onClick={() => void handleReview(item.id, "confirmed")}
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy || (item.is_shared && !isAdmin)}
                          onClick={() => void handleReview(item.id, "dismissed")}
                        >
                          Dismiss
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy}
                          onClick={() => void handleEscalate(item.id)}
                        >
                          Escalate to Hunt
                        </button>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}

      {tab === "graph" && (
        <div className="sub-card">
          <div className="meta-grid">
            <label>
              Root Entity Key
              <input
                type="text"
                list="m29-root-keys"
                value={rootKey}
                onChange={(e) => setRootKey(e.target.value)}
                placeholder="threat_actor:uuid or mitre_technique:T1059"
              />
              <datalist id="m29-root-keys">
                {knownKeys.map((k) => (
                  <option key={k} value={k} />
                ))}
              </datalist>
            </label>
            <label>
              Depth
              <select
                value={String(graphDepth)}
                onChange={(e) => setGraphDepth(e.target.value === "2" ? 2 : 1)}
              >
                <option value="1">1 Hop</option>
                <option value="2">2 Hops</option>
              </select>
            </label>
            <label>
              Min Score
              <select value={graphMinScore} onChange={(e) => setGraphMinScore(e.target.value)}>
                <option value="0">Any (0%+)</option>
                <option value="0.5">50%+</option>
                <option value="0.7">70%+</option>
                <option value="0.85">85%+</option>
              </select>
            </label>
          </div>
          <div className="action-row">
            <button
              type="button"
              className="action-btn"
              disabled={graphLoading || !rootKey.trim()}
              onClick={() => void loadNeighborhood(rootKey)}
            >
              Load Neighborhood
            </button>
            <span className="revision-meta">
              Solid edge = direct/confirmed/analyst · Dashed amber edge = derived hypothesis
            </span>
          </div>

          {graphLoading ? (
            <LoadingSkeleton label="Rendering SVG neighborhood graph..." />
          ) : !graph || graph.nodes.length === 0 ? (
            <EmptyState
              title="No graph loaded"
              description="Select a root entity key from the ledger or enter one above."
            />
          ) : (
            <>
              {graph.truncated && (
                <div className="status-card" role="status">
                  Graph truncated at {graph.max_nodes} nodes. Increase min score or reduce depth.
                </div>
              )}
              <svg
                viewBox="0 0 760 480"
                width="100%"
                role="img"
                aria-label={`Entity correlation neighborhood graph for ${graph.root_entity_key}`}
                style={{
                  border: "1px solid var(--border-subtle, #334155)",
                  borderRadius: "8px",
                  background: "var(--surface-elevated, #0f172a)",
                }}
              >
                {graph.edges.map((edge) => {
                  const src = layoutNodes.get(edge.source_key);
                  const dst = layoutNodes.get(edge.target_key);
                  if (!src || !dst) return null;
                  return (
                    <g key={edge.id} data-edge-hypothesis={edge.is_hypothesis ? "true" : "false"}>
                      <line
                        x1={src.x}
                        y1={src.y}
                        x2={dst.x}
                        y2={dst.y}
                        stroke={edge.is_hypothesis ? "#f59e0b" : "#38bdf8"}
                        strokeWidth={edge.is_hypothesis ? 1.8 : 2.4}
                        strokeDasharray={edge.is_hypothesis ? "6 4" : undefined}
                      />
                    </g>
                  );
                })}
                {Array.from(layoutNodes.values()).map(({ x, y, node }) => (
                  <g
                    key={node.entity_key}
                    style={{ cursor: "pointer" }}
                    onClick={() => setRootKey(node.entity_key)}
                  >
                    <circle
                      cx={x}
                      cy={y}
                      r={node.is_root ? 22 : 15}
                      fill={node.is_root ? "#0ea5e9" : "#1e293b"}
                      stroke={node.is_root ? "#e0f2fe" : "#64748b"}
                      strokeWidth={2}
                    />
                    <text
                      x={x}
                      y={y + (node.is_root ? 36 : 29)}
                      textAnchor="middle"
                      fontSize="11"
                      fill="#e2e8f0"
                    >
                      {node.label.slice(0, 24)}
                    </text>
                  </g>
                ))}
              </svg>

              <ul className="revision-list" aria-label="Accessible neighborhood node list">
                {graph.nodes.map((node) => (
                  <li key={node.entity_key} className="revision-item">
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setRootKey(node.entity_key)}
                    >
                      {node.entity_type}: {node.label} (hop {node.depth})
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}

      <div className="sub-card">
        <h3 className="sub-card-title">Recent Correlation Runs</h3>
        {runs.length === 0 ? (
          <p className="muted-line">No correlation runs executed yet.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Scope</th>
                <th>Status</th>
                <th>Scanned</th>
                <th>Created</th>
                <th>Updated</th>
                <th>Direct / Derived</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id}>
                  <td>{r.scope}</td>
                  <td>{r.status}</td>
                  <td>{r.entities_scanned}</td>
                  <td>{r.links_created}</td>
                  <td>{r.links_updated}</td>
                  <td>
                    {r.direct_links_found} / {r.derived_links_found}
                  </td>
                  <td>{r.duration_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
