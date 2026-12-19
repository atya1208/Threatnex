import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { EpistemicBadge, TlpBadge } from "../../components/ui/Badge";
import { EmptyState, ErrorBanner } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";
import { HuntGraphCanvas, type GraphEdge, type GraphNode } from "./HuntGraphCanvas";

interface HuntNodeDetail extends GraphNode {
  node_key: string;
  source_name: string;
  reference_url: string | null;
  metadata: Record<string, unknown>;
  collected_at: string;
}

interface HuntEvidenceItem {
  id: string;
  title: string;
  collection_method: string;
  source_name: string;
  reference_url: string | null;
  defanged_indicator: string | null;
  summary: string;
  observed_at: string | null;
  collected_at: string;
  confidence: number;
  epistemic_label: string;
  is_preserved: boolean;
  retention_hold_reason: string | null;
}

interface HuntTimelineItem {
  id: string;
  step_number: number;
  event_type: string;
  title: string;
  details: string | null;
  epistemic_label: string;
  occurred_at: string;
  node_count_at_step?: number;
  edge_count_at_step?: number;
}

interface HuntCaseSummary {
  id: string;
  case_code: string;
  title: string;
  status: "open" | "active" | "monitoring" | "closed";
  priority: "low" | "medium" | "high" | "critical";
  classification: string;
  tags: string[];
  is_preserved: boolean;
  node_count: number;
  edge_count: number;
  evidence_count: number;
}

interface HuntCaseDetail extends HuntCaseSummary {
  hypothesis: string | null;
  detection_artifacts: Array<{
    id: string;
    artifact_type: string;
    title: string;
    rule_body: string;
  }>;
  nodes: HuntNodeDetail[];
  nodes_total: number;
  truncated: boolean;
  edges: GraphEdge[];
  evidence: HuntEvidenceItem[];
  timeline_events: HuntTimelineItem[];
  recommended_next_steps: Array<{ action: string; epistemic_label: string }>;
}

interface RetentionPolicyItem {
  data_class: string;
  retention_hours: number;
  auto_cleanup_enabled: boolean;
  protect_case_evidence: boolean;
  protect_report_linked: boolean;
}

interface HuntingRoomViewProps {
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

function parseSeedFromHash(): { seedType: string; seedId: string } {
  const hash = globalThis.location.hash || "";
  const idx = hash.indexOf("?");
  if (idx === -1) return { seedType: "", seedId: "" };
  const params = new URLSearchParams(hash.slice(idx + 1));
  return { seedType: params.get("seed_type") || "", seedId: params.get("seed_id") || "" };
}

export function HuntingRoomView({ currentUser, csrfToken }: HuntingRoomViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [cases, setCases] = useState<HuntCaseSummary[]>([]);
  const [counts, setCounts] = useState({ total: 0, open: 0, active: 0, monitoring: 0, closed: 0, preserved: 0 });
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [detail, setDetail] = useState<HuntCaseDetail | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState("");
  const [bottomTab, setBottomTab] = useState<"timeline" | "evidence" | "artifacts" | "replay">("timeline");

  // Replay scrubber (M35)
  const [replayStep, setReplayStep] = useState(1);

  // Filters & Create form
  const initialSeed = parseSeedFromHash();
  const [statusFilter, setStatusFilter] = useState("");
  const [search, setSearch] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newHypothesis, setNewHypothesis] = useState("");
  const [seedType, setSeedType] = useState(initialSeed.seedType);
  const [seedId, setSeedId] = useState(initialSeed.seedId);

  // Manual pivot & notes
  const [pivotType, setPivotType] = useState("domain");
  const [pivotLabel, setPivotLabel] = useState("");
  const [pivotSource, setPivotSource] = useState("Manual Analyst Observation");
  const [noteTitle, setNoteTitle] = useState("");
  const [noteDetails, setNoteDetails] = useState("");

  // Retention dry-run (admin)
  const [policies, setPolicies] = useState<RetentionPolicyItem[]>([]);
  const [dryRunResult, setDryRunResult] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadCases = useCallback(async () => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    const params = new URLSearchParams();
    if (statusFilter) params.set("status", statusFilter);
    if (search.trim()) params.set("search", search.trim());
    const qs = params.toString() ? `?${params.toString()}` : "";
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases${qs}`, {
        credentials: "include",
      });
      if (!resp.ok) throw new Error(`Failed to load hunt cases (HTTP ${resp.status}).`);
      const data = (await resp.json()) as {
        items: HuntCaseSummary[];
        counts: typeof counts;
      };
      if (!isMountedRef.current) return;
      setCases(data.items);
      setCounts(data.counts);
      setSelectedCaseId((prev) =>
        prev && data.items.some((c) => c.id === prev) ? prev : (data.items[0]?.id ?? "")
      );
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to load cases.");
    }
  }, [currentUser, statusFilter, search]);

  const loadCaseDetail = useCallback(
    async (caseId: string) => {
      if (!currentUser || !caseId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases/${caseId}`, {
          credentials: "include",
        });
        if (!resp.ok) throw new Error(`Failed to load hunt case (HTTP ${resp.status}).`);
        const data = (await resp.json()) as HuntCaseDetail;
        if (!isMountedRef.current) return;
        setDetail(data);
        setSelectedNodeId((prev) =>
          prev && data.nodes.some((n) => n.id === prev) ? prev : (data.nodes[0]?.id ?? "")
        );
        setReplayStep(Math.max(1, data.timeline_events.length));
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setDetail(null);
        setErrorMessage(err instanceof Error ? err.message : "Failed to load hunt case.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadCases();
  }, [loadCases]);

  useEffect(() => {
    if (selectedCaseId) void loadCaseDetail(selectedCaseId);
    else setDetail(null);
  }, [selectedCaseId, loadCaseDetail]);

  const handleCreateCase = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({
          title: newTitle.trim(),
          hypothesis: newHypothesis.trim() || null,
          seed_entity_type: seedType || null,
          seed_entity_id: seedId.trim() || null,
        }),
      });
      const body = (await resp.json().catch(() => null)) as
        | HuntCaseSummary
        | { detail?: string }
        | null;
      if (!resp.ok) throw new Error((body && "detail" in body && body.detail) || `HTTP ${resp.status}`);
      const created = body as HuntCaseSummary;
      if (!isMountedRef.current) return;
      setNotice(`Opened hunt case ${created.case_code}.`);
      setNewTitle("");
      setNewHypothesis("");
      setSelectedCaseId(created.id);
      await loadCases();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Create hunt failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleLocalPivot = async () => {
    if (!csrfToken || !detail || !selectedNodeId) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/hunting/cases/${detail.id}/nodes/${selectedNodeId}/pivot`,
        {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
          credentials: "include",
        }
      );
      const body = (await resp.json().catch(() => null)) as {
        status?: string;
        nodes_created?: number;
        edges_created?: number;
      } | null;
      if (!resp.ok) throw new Error(`Pivot failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(
        `Pivot ${body?.status ?? "done"}: ${body?.nodes_created ?? 0} nodes, ${body?.edges_created ?? 0} edges added.`
      );
      await loadCaseDetail(detail.id);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Pivot failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleManualPivot = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken || !detail || !pivotLabel.trim()) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases/${detail.id}/nodes`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({
          node_type: pivotType,
          label: pivotLabel.trim(),
          source_name: pivotSource.trim() || "Manual Analyst",
          epistemic_label: "hypothesis",
          is_manual_pivot: true,
          connect_from_node_id: selectedNodeId || null,
          relation_type: "analyst_hypothesis",
        }),
      });
      if (!resp.ok) throw new Error(`Manual pivot failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setPivotLabel("");
      setNotice("Manual hypothesis node added offline.");
      await loadCaseDetail(detail.id);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Manual pivot failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken || !detail || !noteTitle.trim()) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases/${detail.id}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify({
          event_type: "analyst_note",
          title: noteTitle.trim(),
          details: noteDetails.trim() || null,
        }),
      });
      if (!resp.ok) throw new Error(`Add note failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNoteTitle("");
      setNoteDetails("");
      setNotice("Note appended to replay timeline.");
      await loadCaseDetail(detail.id);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Note failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleCloneCase = async () => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases/${detail.id}/clone`, {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) throw new Error(`Clone failed (HTTP ${resp.status}).`);
      const cloned = (await resp.json()) as HuntCaseSummary;
      if (!isMountedRef.current) return;
      setNotice(`Cloned hunt case to ${cloned.case_code}.`);
      setSelectedCaseId(cloned.id);
      await loadCases();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Clone failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handlePatchCase = async (patch: Record<string, unknown>, label: string) => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/hunting/cases/${detail.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        body: JSON.stringify(patch),
      });
      if (!resp.ok) throw new Error(`${label} failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(`${label} updated.`);
      await Promise.all([loadCases(), loadCaseDetail(detail.id)]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : `${label} failed.`);
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleRetentionDryRun = async () => {
    if (!csrfToken) return;
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [polResp, runResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/hunting/retention/policies`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/hunting/retention/dry-run`, {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken },
          credentials: "include",
        }),
      ]);
      if (polResp.ok) setPolicies((await polResp.json()) as RetentionPolicyItem[]);
      if (runResp.ok) {
        const res = (await runResp.json()) as {
          eligible_bookmarks: number;
          protected_skipped: number;
        };
        setDryRunResult(
          `Dry-run only (0 deleted): ${res.eligible_bookmarks} eligible, ${res.protected_skipped} protected/preserved skipped.`
        );
      }
    } catch {
      setErrorMessage("Retention dry-run failed.");
    }
  };

  const selectedNode = detail?.nodes.find((n) => n.id === selectedNodeId) ?? null;
  const maxSteps = Math.max(1, detail?.timeline_events.length ?? 1);
  const currentReplayEvent =
    detail?.timeline_events[Math.min(replayStep, detail.timeline_events.length) - 1] ?? null;

  return (
    <section className="status-card" aria-labelledby="hunting-heading">
      <div className="status-header">
        <div>
          <h2 id="hunting-heading" className="panel-title">
            Threat Hunting Room (M30–M35)
          </h2>
          <p className="panel-subtitle">
            Dedicated 4-panel workbench with native SVG relationship graph, offline manual pivots,
            evidence preservation, deterministic replay scrubber, and Report Studio escalation.
          </p>
        </div>
        {currentUser && detail && (
          <div className="action-row">
            {canManage && (
              <>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  disabled={busy}
                  onClick={() => void handleCloneCase()}
                >
                  Clone Hunt
                </button>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  disabled={busy}
                  onClick={() =>
                    void handlePatchCase(
                      detail.is_preserved
                        ? { is_preserved: false }
                        : { is_preserved: true, retention_hold_reason: "Analyst hold from Hunting Room" },
                      "Preservation hold"
                    )
                  }
                >
                  {detail.is_preserved ? "Preserved" : "Preserve"}
                </button>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  disabled={busy}
                  onClick={() =>
                    void handlePatchCase(
                      { status: detail.status === "closed" ? "active" : "closed" },
                      detail.status === "closed" ? "Reopen hunt" : "Close hunt"
                    )
                  }
                >
                  {detail.status === "closed" ? "Reopen" : "Close"}
                </button>
              </>
            )}
            <a
              href={`${getFrontendEnv().apiBaseUrl}/hunting/cases/${encodeURIComponent(detail.id)}/export`}
              className="action-btn action-btn-secondary action-btn-compact"
              download={`${detail.case_code}.json`}
            >
              Export JSON
            </a>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => {
                globalThis.location.hash = `#/reports?context=hunt_case&id=${encodeURIComponent(detail.id)}`;
              }}
            >
              Create Report from Hunt
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <EmptyState title="Sign in required" description="Sign in to enter the Threat Hunting Room." />
      )}
      {errorMessage && <ErrorBanner message={errorMessage} />}
      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid">
            <div className="meta-item"><dt>Total Hunts</dt><dd>{counts.total}</dd></div>
            <div className="meta-item"><dt>Open</dt><dd>{counts.open}</dd></div>
            <div className="meta-item"><dt>Active</dt><dd>{counts.active}</dd></div>
            <div className="meta-item"><dt>Closed</dt><dd>{counts.closed}</dd></div>
            <div className="meta-item"><dt>Preserved Holds</dt><dd>{counts.preserved}</dd></div>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "minmax(15rem, 1fr) minmax(20rem, 2fr) minmax(15rem, 1fr)",
              gap: "0.75rem",
              alignItems: "start",
            }}
          >
            {/* Panel 1: Left Rail */}
            <div className="sub-card">
              <h3 className="sub-card-title">Hunt Cases</h3>
              <div className="filter-row">
                <input
                  type="text"
                  className="filter-input"
                  placeholder="Search cases..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <select
                  className="filter-input"
                  aria-label="Filter status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">All statuses</option>
                  <option value="open">open</option>
                  <option value="active">active</option>
                  <option value="monitoring">monitoring</option>
                  <option value="closed">closed</option>
                </select>
              </div>
              <ul className="revision-list">
                {cases.map((c) => (
                  <li key={c.id} className="revision-item">
                    <button
                      type="button"
                      className={`action-btn action-btn-compact ${c.id === selectedCaseId ? "" : "action-btn-secondary"}`}
                      onClick={() => setSelectedCaseId(c.id)}
                    >
                      {c.case_code}
                    </button>
                    <div className="revision-desc">{c.title}</div>
                    <div className="revision-meta">
                      {c.status} · {c.node_count} nodes · {c.evidence_count} ev
                    </div>
                  </li>
                ))}
              </ul>

              {canManage && (
                <form className="auth-form invite-block" onSubmit={(e) => void handleCreateCase(e)}>
                  <h4 className="sub-card-title">New Hunt</h4>
                  {seedType && seedId && (
                    <div className="flag-row">
                      <span className="tiny-pill">
                        Seed: {seedType} · {seedId.slice(0, 8)}
                      </span>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => {
                          setSeedType("");
                          setSeedId("");
                        }}
                      >
                        Clear
                      </button>
                    </div>
                  )}
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="Hunt title"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    required
                  />
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="Initial hypothesis"
                    value={newHypothesis}
                    onChange={(e) => setNewHypothesis(e.target.value)}
                  />
                  <button type="submit" className="action-btn action-btn-compact" disabled={busy}>
                    Open Hunt Case
                  </button>
                </form>
              )}

              {isAdmin && (
                <div className="invite-block auth-form">
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    onClick={() => void handleRetentionDryRun()}
                  >
                    Retention Dry-Run
                  </button>
                  {dryRunResult && <div className="info-box">{dryRunResult}</div>}
                  {policies.length > 0 && (
                    <div className="revision-meta">
                      Transient noise default: {policies[0].retention_hours}h
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Panel 2: Center Graph Canvas */}
            <div>
              {detail ? (
                <HuntGraphCanvas
                  nodes={detail.nodes}
                  edges={detail.edges}
                  nodesTotal={detail.nodes_total}
                  truncated={detail.truncated}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={setSelectedNodeId}
                />
              ) : (
                <EmptyState title="Select or open a hunt case" description="Graph renders here." />
              )}
            </div>

            {/* Panel 3: Right Inspector */}
            <div className="sub-card">
              <h3 className="sub-card-title">Node Inspector</h3>
              {!selectedNode ? (
                <p className="muted-line">Click a graph node to inspect provenance &amp; pivot.</p>
              ) : (
                <>
                  <div className="flag-row">
                    <span className="tiny-pill">{selectedNode.node_type}</span>
                    <EpistemicBadge label={selectedNode.epistemic_label} />
                  </div>
                  <div className="revision-desc">
                    <strong>{selectedNode.label}</strong>
                  </div>
                  {selectedNode.defanged_value && (
                    <div className="masked-url-box">
                      <span className="masked-label">Defanged Indicator</span>
                      <code className="masked-value">{selectedNode.defanged_value}</code>
                    </div>
                  )}
                  <div className="revision-meta">
                    Source: {selectedNode.source_name} · conf {selectedNode.confidence}%
                  </div>
                  {safeExternalUrl(selectedNode.reference_url) && (
                    <a
                      href={safeExternalUrl(selectedNode.reference_url) ?? "#"}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="revision-meta"
                    >
                      External Reference
                    </a>
                  )}
                  {canManage && (
                    <button
                      type="button"
                      className="action-btn action-btn-compact"
                      onClick={() => void handleLocalPivot()}
                      disabled={busy}
                    >
                      Run Local Pivot
                    </button>
                  )}
                </>
              )}

              {canManage && detail && (
                <form className="auth-form invite-block" onSubmit={(e) => void handleManualPivot(e)}>
                  <h4 className="sub-card-title">Add Manual Pivot (Offline)</h4>
                  <select
                    className="filter-input"
                    value={pivotType}
                    onChange={(e) => setPivotType(e.target.value)}
                  >
                    <option value="domain">domain</option>
                    <option value="ip">ip</option>
                    <option value="asn">asn</option>
                    <option value="certificate">certificate</option>
                    <option value="custom_artifact">custom_artifact</option>
                  </select>
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="Entity label / value"
                    value={pivotLabel}
                    onChange={(e) => setPivotLabel(e.target.value)}
                    required
                  />
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="Source name"
                    value={pivotSource}
                    onChange={(e) => setPivotSource(e.target.value)}
                  />
                  <button type="submit" className="action-btn action-btn-secondary action-btn-compact" disabled={busy}>
                    Add Hypothesis Node
                  </button>
                </form>
              )}

              {detail && detail.recommended_next_steps.length > 0 && (
                <div className="invite-block">
                  <h4 className="sub-card-title">Recommended Next Steps</h4>
                  <ul className="revision-list">
                    {detail.recommended_next_steps.map((s, idx) => (
                      <li key={idx} className="revision-meta">
                        <EpistemicBadge label={s.epistemic_label} /> {s.action}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>

          {/* Panel 4: Bottom Drawer (Timeline, Evidence, Artifacts, Replay) */}
          {detail && (
            <div className="sub-card">
              <div className="sub-card-header">
                <div className="tab-list" role="tablist">
                  {(["timeline", "evidence", "artifacts", "replay"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      role="tab"
                      aria-selected={bottomTab === tab}
                      className={`tab-btn ${bottomTab === tab ? "tab-btn-active" : ""}`}
                      onClick={() => setBottomTab(tab)}
                    >
                      {tab.toUpperCase()}
                    </button>
                  ))}
                </div>
                <TlpBadge level={detail.classification} />
              </div>

              {bottomTab === "timeline" && (
                <div className="auth-form">
                  <ul className="revision-list">
                    {detail.timeline_events.map((ev) => (
                      <li key={ev.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">Step {ev.step_number}</span>
                          <span className="tiny-pill tiny-pill-muted">{ev.event_type}</span>
                          <EpistemicBadge label={ev.epistemic_label} />
                          <span className="revision-meta">{ev.occurred_at}</span>
                        </div>
                        <div className="revision-desc">{ev.title}</div>
                        {ev.details && <div className="revision-meta">{ev.details}</div>}
                      </li>
                    ))}
                  </ul>
                  {canManage && (
                    <form className="filter-row" onSubmit={(e) => void handleAddNote(e)}>
                      <input
                        type="text"
                        className="filter-input"
                        placeholder="Note title"
                        value={noteTitle}
                        onChange={(e) => setNoteTitle(e.target.value)}
                        required
                      />
                      <input
                        type="text"
                        className="filter-input"
                        placeholder="Details"
                        value={noteDetails}
                        onChange={(e) => setNoteDetails(e.target.value)}
                      />
                      <button type="submit" className="action-btn action-btn-compact" disabled={busy}>
                        Append Note
                      </button>
                    </form>
                  )}
                </div>
              )}

              {bottomTab === "evidence" && (
                <ul className="revision-list">
                  {detail.evidence.length === 0 ? (
                    <li className="muted-line">No evidence attached yet.</li>
                  ) : (
                    detail.evidence.map((ev) => (
                      <li key={ev.id} className="revision-item">
                        <div className="revision-top">
                          <strong>{ev.title}</strong>
                          <span className="tiny-pill">{ev.collection_method}</span>
                          {ev.is_preserved && <span className="tiny-pill">Preserved</span>}
                        </div>
                        {ev.defanged_indicator && (
                          <code className="mono-strong">{ev.defanged_indicator}</code>
                        )}
                        <div className="revision-meta">
                          {ev.source_name} · {ev.summary}
                        </div>
                      </li>
                    ))
                  )}
                </ul>
              )}

              {bottomTab === "artifacts" && (
                <ul className="revision-list">
                  {detail.detection_artifacts.length === 0 ? (
                    <li className="muted-line">No detection artifacts attached yet.</li>
                  ) : (
                    detail.detection_artifacts.map((a) => (
                      <li key={a.id} className="revision-item">
                        <strong>
                          {a.artifact_type.toUpperCase()}: {a.title}
                        </strong>
                        <pre className="masked-value" style={{ whiteSpace: "pre-wrap" }}>
                          {a.rule_body}
                        </pre>
                      </li>
                    ))
                  )}
                </ul>
              )}

              {bottomTab === "replay" && (
                <div className="auth-form">
                  <div className="action-row">
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setReplayStep((s) => Math.max(1, s - 1))}
                      disabled={replayStep <= 1}
                    >
                      Prev Step
                    </button>
                    <input
                      type="range"
                      aria-label="Replay step scrubber"
                      min={1}
                      max={maxSteps}
                      value={Math.min(replayStep, maxSteps)}
                      onChange={(e) => setReplayStep(Number(e.target.value))}
                      style={{ flex: 1 }}
                    />
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setReplayStep((s) => Math.min(maxSteps, s + 1))}
                      disabled={replayStep >= maxSteps}
                    >
                      Next Step
                    </button>
                    <span className="mono-strong">
                      Step {Math.min(replayStep, maxSteps)} / {detail.timeline_events.length}
                    </span>
                  </div>
                  {currentReplayEvent ? (
                    <div className="revision-item">
                      <div className="revision-top">
                        <span className="tiny-pill">Step {currentReplayEvent.step_number}</span>
                        <span className="tiny-pill tiny-pill-muted">
                          {currentReplayEvent.event_type}
                        </span>
                        <EpistemicBadge label={currentReplayEvent.epistemic_label} />
                      </div>
                      <div className="revision-desc">{currentReplayEvent.title}</div>
                      {currentReplayEvent.details && (
                        <div className="revision-meta">{currentReplayEvent.details}</div>
                      )}
                    </div>
                  ) : (
                    <p className="muted-line">No persisted replay steps recorded.</p>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
