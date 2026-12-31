import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { createPortal } from "react-dom";
import { Crosshair } from "lucide-react";
import { EpistemicBadge, StatusBadge, TlpBadge } from "../../components/ui/Badge";
import { IconClose } from "../../components/ui/Icons";
import { EmptyState, ErrorBanner } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import { formatAnalystTimestamp, formatEventLabel } from "../../lib/timeFormat";
import type { AuthUser } from "../auth/types";
import { CyberChefLitePanel } from "./CyberChefLitePanel";
import { HuntGraphCanvas, type GraphEdge, type GraphNode } from "./HuntGraphCanvas";
import {
  HUNT_WORKFLOW_STAGES,
  isAdjacentStageTransition,
  isDefangedIndicator,
} from "./huntWorkflowContract";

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

const BACKEND_RELATION_TYPES = new Set([
  "resolves_to",
  "hosted_in_asn",
  "uses_certificate",
  "shares_certificate",
  "attributed_to",
  "delivers",
  "part_of_campaign",
  "exploits_cve",
  "references",
  "co_occurs_with",
  "analyst_hypothesis",
]);

function toBackendRelationType(edge: string): string {
  const normalized = edge.trim().toLowerCase();
  if (BACKEND_RELATION_TYPES.has(normalized)) return normalized;
  const aliasMap: Record<string, string> = {
    shares_certificate_with: "shares_certificate",
    linked_to_cve: "exploits_cve",
    exploits: "exploits_cve",
    seen_in_campaign: "part_of_campaign",
    references_source: "references",
    drops: "delivers",
    downloads_from: "delivers",
    uses_malware: "delivers",
    hosts: "hosted_in_asn",
    shares_asn_with: "hosted_in_asn",
    shares_nameserver_with: "co_occurs_with",
    communicates_with: "co_occurs_with",
    redirects_to: "co_occurs_with",
    beacon_to: "co_occurs_with",
  };
  return aliasMap[normalized] ?? "analyst_hypothesis";
}

function formatFastApiError(body: unknown, status: number, fallback: string): string {
  if (body && typeof body === "object") {
    const rec = body as { detail?: unknown; error?: { message?: string } };
    if (Array.isArray(rec.detail) && rec.detail.length > 0) {
      const parts = rec.detail.map((item) => {
        if (item && typeof item === "object") {
          const entry = item as { loc?: unknown[]; msg?: string };
          const loc = Array.isArray(entry.loc) ? entry.loc.filter((p) => p !== "body").join(".") : "";
          return loc ? `${loc}: ${entry.msg ?? "invalid"}` : (entry.msg ?? "invalid");
        }
        return String(item);
      });
      return `${fallback} (HTTP ${status}): ${parts.join("; ")}`;
    }
    if (typeof rec.detail === "string" && rec.detail.trim()) {
      return `${fallback} (HTTP ${status}): ${rec.detail}`;
    }
    if (rec.error?.message) {
      return `${fallback} (HTTP ${status}): ${rec.error.message}`;
    }
  }
  return `${fallback} (HTTP ${status}).`;
}

const RELATIONSHIP_EDGES_21 = [
  "resolves_to",
  "hosts",
  "communicates_with",
  "drops",
  "downloads_from",
  "impersonates",
  "linked_to_cve",
  "exploits",
  "shares_certificate_with",
  "shares_asn_with",
  "shares_nameserver_with",
  "redirects_to",
  "beacon_to",
  "attributed_to",
  "uses_malware",
  "uses_technique",
  "targets_sector",
  "targets_region",
  "seen_in_campaign",
  "references_source",
  "analyst_hypothesis",
] as const;

const INTERNAL_SEARCH_SOURCES = [
  "siem",
  "edr",
  "dns_logs",
  "proxy_logs",
  "firewall_logs",
  "email_gateway",
  "cloud_logs",
  "identity_logs",
] as const;

interface HuntSummaries {
  generated_at_utc: string;
  daily: Record<string, number>;
  weekly: Record<string, number>;
  top_cves: string[];
  top_malware: string[];
  top_actors: string[];
}

export function HuntingRoomView({ currentUser, csrfToken }: HuntingRoomViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [cases, setCases] = useState<HuntCaseSummary[]>([]);
  const [counts, setCounts] = useState({
    total: 0,
    open: 0,
    active: 0,
    monitoring: 0,
    closed: 0,
    preserved: 0,
  });
  const [selectedCaseId, setSelectedCaseId] = useState("");
  const [detail, setDetail] = useState<HuntCaseDetail | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState("");
  const HUNT_STAGES = ["hypothesis", "collection", "analysis", "correlation", "finding", "conclusion"] as const;
  const [huntStage, setHuntStage] = useState<(typeof HUNT_STAGES)[number]>("hypothesis");
  const [bottomTab, setBottomTab] = useState<"timeline" | "evidence" | "artifacts" | "replay">(
    "timeline"
  );

  // Analyst-first overlays & drawers (closed by default to maximize canvas width)
  const [casesDrawerOpen, setCasesDrawerOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [pivotFormOpen, setPivotFormOpen] = useState(false);
  const [newHuntOpen, setNewHuntOpen] = useState(false);
  const [cyberChefOpen, setCyberChefOpen] = useState(false);
  const [summariesOpen, setSummariesOpen] = useState(false);
  const [overflowOpen, setOverflowOpen] = useState(false);
  const [relationshipEdges, setRelationshipEdges] = useState<string[]>([...RELATIONSHIP_EDGES_21]);
  const [internalSources, setInternalSources] = useState<string[]>([...INTERNAL_SEARCH_SOURCES]);
  const [summaries, setSummaries] = useState<HuntSummaries | null>(null);
  const [dismissedQueueIds, setDismissedQueueIds] = useState<string[]>([]);

  // Replay scrubber (M35)
  const [replayStep, setReplayStep] = useState(1);
  const [expandedTimelineIds, setExpandedTimelineIds] = useState<string[]>([]);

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
  const [pivotRelation, setPivotRelation] = useState("analyst_hypothesis");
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

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setInspectorOpen(false);
        setPivotFormOpen(false);
        setCasesDrawerOpen(false);
        setNewHuntOpen(false);
        setOverflowOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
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

  const handleSelectNode = (nodeId: string) => {
    setSelectedNodeId(nodeId);
    setInspectorOpen(true);
  };

  const handleRemoveNode = (nodeId: string) => {
    if (!detail) return;
    const removed = detail.nodes.find((n) => n.id === nodeId);
    const nextNodes = detail.nodes.filter((n) => n.id !== nodeId);
    const nextEdges = detail.edges.filter(
      (e) => e.source_node_id !== nodeId && e.target_node_id !== nodeId
    );
    setDetail({
      ...detail,
      nodes: nextNodes,
      edges: nextEdges,
      nodes_total: Math.max(0, detail.nodes_total - (removed ? 1 : 0)),
    });
    if (selectedNodeId === nodeId) {
      setSelectedNodeId("");
    }
    setInspectorOpen(false);
    setNotice(
      removed
        ? `Removed "${removed.label}" and its linked edges from the active graph view.`
        : "Removed node from the active graph view."
    );
  };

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
      if (!resp.ok) {
        throw new Error((body && "detail" in body && body.detail) || `HTTP ${resp.status}`);
      }
      const created = body as HuntCaseSummary;
      if (!isMountedRef.current) return;
      setNotice(`Opened hunt case ${created.case_code}.`);
      setNewTitle("");
      setNewHypothesis("");
      setNewHuntOpen(false);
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
      const createdNodes = body?.nodes_created ?? 0;
      const createdEdges = body?.edges_created ?? 0;
      setNotice(
        createdNodes === 0
          ? "No matching local pivots found in database for this indicator — use '+ Add Pivot' to add a hypothesis node."
          : `Pivot ${body?.status ?? "done"}: ${createdNodes} nodes, ${createdEdges} edges added.`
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
    const resolvedRelation = toBackendRelationType(pivotRelation || "analyst_hypothesis");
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
          relation_type: resolvedRelation,
          metadata:
            pivotRelation && pivotRelation !== resolvedRelation
              ? { requested_relation_type: pivotRelation }
              : {},
        }),
      });
      if (!resp.ok) {
        const errBody: unknown = await resp.json().catch(() => null);
        throw new Error(formatFastApiError(errBody, resp.status, "Manual pivot failed"));
      }
      if (!isMountedRef.current) return;
      setPivotLabel("");
      setPivotFormOpen(false);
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
    setOverflowOpen(false);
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
    setOverflowOpen(false);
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
    setOverflowOpen(false);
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
      {/* 6-Stage Threat Hunting Workflow Bar */}
      <div
        data-testid="hunt-workflow-stages"
        className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900 px-4 py-2.5"
      >
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            Hunt Stage:
          </span>
          {HUNT_STAGES.map((st, idx) => {
            const active = huntStage === st;
            return (
              <button
                key={st}
                type="button"
                onClick={() => setHuntStage(st)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold capitalize transition ${
                  active
                    ? "bg-sky-500 text-slate-950"
                    : "border border-slate-800 bg-slate-950 text-slate-300 hover:border-slate-700 hover:text-white"
                }`}
              >
                {idx + 1}. {st}
              </button>
            );
          })}
        </div>
        {selectedNode && (
          <div className="flex items-center gap-2 text-[11px] text-slate-300">
            <span className="rounded bg-slate-800 px-2 py-0.5 font-semibold text-sky-300">
              Selected: {selectedNode.label} ({selectedNode.node_type})
            </span>
            <button
              type="button"
              onClick={() => {
                globalThis.location.hash = "#/reports";
              }}
              className="rounded border border-teal-500/40 bg-teal-500/15 px-2.5 py-0.5 font-semibold text-teal-200 hover:bg-teal-500/25"
            >
              Send to Report
            </button>
          </div>
        )}
      </div>
      {/* Top KPI Strip */}
      {currentUser && (
        <div className="meta-grid" aria-label="Hunt case metrics">
          <div className="meta-item"><dt>Total Hunts</dt><dd>{counts.total}</dd></div>
          <div className="meta-item"><dt>Open</dt><dd>{counts.open}</dd></div>
          <div className="meta-item"><dt>Active</dt><dd>{counts.active}</dd></div>
          <div className="meta-item"><dt>Closed</dt><dd>{counts.closed}</dd></div>
          <div className="meta-item"><dt>Preserved Holds</dt><dd>{counts.preserved}</dd></div>
        </div>
      )}

      {/* Active Hunt Header Bar */}
      {cyberChefOpen && <CyberChefLitePanel />}
      {summariesOpen && (
        <div
          className="sub-card"
          aria-label="Hunt Queue, Summaries, and Suggested Internal Searches"
          style={{ marginBottom: "0.75rem", padding: "0.85rem", gap: "0.75rem" }}
        >
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: "0.75rem" }}>
            <div className="invite-block">
              <h4 className="sub-card-title">Daily &amp; Weekly Hunt Summaries</h4>
              <div className="flag-row">
                <span className="tiny-pill tiny-pill-muted">
                  Daily Sources: {summaries?.daily.sources_checked ?? 0}
                </span>
                <span className="tiny-pill tiny-pill-muted">
                  Daily Refs: {summaries?.daily.references_collected ?? 0}
                </span>
                <span className="tiny-pill tiny-pill-muted">
                  Weekly IOCs: {summaries?.weekly.observables_added ?? 0}
                </span>
                <span className="tiny-pill tiny-pill-muted">
                  Weekly Cases: {summaries?.weekly.cases_opened ?? 0}
                </span>
              </div>
              <p className="muted-line" style={{ marginTop: "0.35rem" }}>
                Top CVEs: {(summaries?.top_cves ?? []).join(", ") || "None recorded"}
              </p>
            </div>
            <div className="invite-block">
              <h4 className="sub-card-title">Hunt Queue</h4>
              {(() => {
                const queueItems = [
                  ...(summaries?.top_cves ?? []).map((cve, i) => ({
                    id: `QUEUE-CVE-${i + 1}`,
                    label: cve,
                    kind: "CVE",
                  })),
                  ...(summaries?.top_malware ?? []).map((mw, i) => ({
                    id: `QUEUE-MW-${i + 1}`,
                    label: mw,
                    kind: "Malware",
                  })),
                  ...(summaries?.top_actors ?? []).map((ac, i) => ({
                    id: `QUEUE-TA-${i + 1}`,
                    label: ac,
                    kind: "Actor",
                  })),
                ].filter((q) => !dismissedQueueIds.includes(q.id));
                if (queueItems.length === 0) {
                  return <p className="muted-line">No pending queue candidates.</p>;
                }
                return (
                  <ul className="revision-list">
                    {queueItems.slice(0, 6).map((q) => (
                      <li
                        key={q.id}
                        className="revision-meta"
                        style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.4rem" }}
                      >
                        <span>
                          <strong>{q.id}</strong> ({q.kind}): {q.label}
                        </span>
                        <span style={{ display: "flex", gap: "0.25rem" }}>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => {
                              setNewTitle(`Hunt: ${q.label}`);
                              setNewHypothesis(`Investigate ${q.kind} signal ${q.label} for internal exposure.`);
                              setNewHuntOpen(true);
                            }}
                          >
                            Convert
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => setDismissedQueueIds((prev) => [...prev, q.id])}
                          >
                            Dismiss
                          </button>
                        </span>
                      </li>
                    ))}
                  </ul>
                );
              })()}
            </div>
            <div className="invite-block">
              <h4 className="sub-card-title">Suggested Internal Searches (8 Log Sources)</h4>
              <div className="flag-row">
                {internalSources.map((src) => (
                  <button
                    key={src}
                    type="button"
                    className="tiny-pill tiny-pill-muted"
                    title={`Copy starter query for ${src}`}
                    onClick={() => {
                      const query = `${src}: indicator OR cve_id | stats count by host`;
                      void navigator.clipboard?.writeText(query).catch(() => {});
                      setNotice(`Copied ${src} starter query.`);
                    }}
                  >
                    {src}
                  </button>
                ))}
              </div>
              <p className="muted-line" style={{ marginTop: "0.35rem" }}>
                21 typed relationship edges enabled for manual pivots.
              </p>
            </div>
          </div>
        </div>
      )}
      <div className="status-header" style={{ alignItems: "center" }}>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.6rem" }}>
          <h2
            id="hunting-heading"
            className="panel-title"
            style={{ marginRight: "0.25rem", display: "inline-flex", alignItems: "center", gap: "0.5rem" }}
          >
            <span
              aria-hidden="true"
              style={{
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center",
                width: "26px",
                height: "26px",
                borderRadius: "8px",
                background: "rgba(6, 182, 212, 0.16)",
                border: "1px solid rgba(34, 211, 238, 0.45)",
                color: "#22d3ee",
              }}
            >
              <Crosshair size={15} />
            </span>
            <span>Threat Hunting Room</span>
          </h2>
          {currentUser && (
            <>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setCasesDrawerOpen(true)}
                aria-label="Open hunt cases drawer"
              >
                Cases ({cases.length})
              </button>
              <select
                className="filter-input"
                aria-label="Active hunt case"
                style={{ minWidth: "13rem" }}
                value={selectedCaseId}
                onChange={(e) => setSelectedCaseId(e.target.value)}
              >
                {cases.length === 0 && <option value="">No hunts yet</option>}
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.case_code} — {c.title}
                  </option>
                ))}
              </select>
              {detail && (
                <>
                  <span className="tiny-pill">{formatEventLabel(detail.status)}</span>
                  <TlpBadge level={detail.classification} />
                </>
              )}
            </>
          )}
        </div>

        {currentUser && (
          <div className="action-row" style={{ position: "relative" }}>
            {canManage && (
              <button
                type="button"
                className="btn-neon btn-neon-emerald"
                onClick={() => setNewHuntOpen(true)}
              >
                + New Hunt
              </button>
            )}
            {detail && (
              <button
                type="button"
                className="btn-neon btn-neon-cyan"
                onClick={() => {
                  globalThis.location.hash = `#/reports?context=hunt_case&id=${encodeURIComponent(detail.id)}`;
                }}
              >
                Create Report
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setCyberChefOpen((prev) => !prev)}
            >
              {cyberChefOpen ? "Hide CyberChef-Lite" : "CyberChef-Lite"}
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => {
                const next = !summariesOpen;
                setSummariesOpen(next);
                if (next && !summaries && currentUser) {
                  const { apiBaseUrl } = getFrontendEnv();
                  void globalThis
                    .fetch(`${apiBaseUrl}/hunting/schema-meta`, { credentials: "include" })
                    .then((r) => (r.ok ? r.json() : null))
                    .then((meta: { relationship_edges?: string[]; internal_search_sources?: string[] } | null) => {
                      if (!isMountedRef.current || !meta) return;
                      if (meta.relationship_edges?.length) setRelationshipEdges(meta.relationship_edges);
                      if (meta.internal_search_sources?.length) setInternalSources(meta.internal_search_sources);
                    })
                    .catch(() => {});
                  void globalThis
                    .fetch(`${apiBaseUrl}/hunting/summaries`, { credentials: "include" })
                    .then((r) => (r.ok ? r.json() : null))
                    .then((data: HuntSummaries | null) => {
                      if (!isMountedRef.current || !data) return;
                      setSummaries(data);
                    })
                    .catch(() => {});
                }
              }}
            >
              {summariesOpen ? "Hide Queue & Summaries" : "Queue & Summaries"}
            </button>
            {detail && (
              <div style={{ position: "relative" }}>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  aria-expanded={overflowOpen}
                  aria-label="More hunt actions"
                  onClick={() => setOverflowOpen((prev) => !prev)}
                >
                  Actions ▾
                </button>
                {overflowOpen && (
                  <div
                    role="menu"
                    className="sub-card"
                    style={{
                      position: "absolute",
                      right: 0,
                      top: "calc(100% + 6px)",
                      minWidth: "180px",
                      zIndex: 55,
                      padding: "0.45rem",
                      gap: "0.3rem",
                    }}
                  >
                    {canManage && (
                      <>
                        <button
                          type="button"
                          role="menuitem"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy}
                          onClick={() => void handleCloneCase()}
                        >
                          Clone Hunt
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy}
                          onClick={() =>
                            void handlePatchCase(
                              detail.is_preserved
                                ? { is_preserved: false }
                                : {
                                    is_preserved: true,
                                    retention_hold_reason: "Analyst hold from Hunting Room",
                                  },
                              "Preservation hold"
                            )
                          }
                        >
                          {detail.is_preserved ? "Remove Hold" : "Preserve Hold"}
                        </button>
                        <button
                          type="button"
                          role="menuitem"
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
                      role="menuitem"
                      href={`${getFrontendEnv().apiBaseUrl}/hunting/cases/${encodeURIComponent(detail.id)}/export`}
                      className="action-btn action-btn-secondary action-btn-compact"
                      download={`${detail.case_code}.json`}
                      onClick={() => setOverflowOpen(false)}
                    >
                      Export JSON
                    </a>
                    {isAdmin && (
                      <button
                        type="button"
                        role="menuitem"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => void handleRetentionDryRun()}
                      >
                        Retention Dry-Run
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {!currentUser && (
        <EmptyState
          title="Sign in required"
          description="Sign in to enter the Threat Hunting Room."
        />
      )}
      {errorMessage && <ErrorBanner message={errorMessage} />}
      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}
      {dryRunResult && (
        <div className="info-box" role="status">
          {dryRunResult}
          {policies.length > 0 && ` · Transient default: ${policies[0].retention_hours}h`}
        </div>
      )}

      {currentUser && (
        <>
          {/* Primary Full-Width Relationship Graph Stage */}
          <div style={{ width: "100%" }}>
            {detail ? (
              <>
                <div
                  aria-label="10-stage hunt workflow contract"
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: "0.35rem",
                    alignItems: "center",
                    marginBottom: "0.6rem",
                    padding: "0.5rem 0.65rem",
                    borderRadius: "var(--tnx-radius-md, 8px)",
                    border: "1px solid var(--tnx-border-default, #334155)",
                  }}
                >
                  {HUNT_WORKFLOW_STAGES.map((stage, idx) => {
                    const currentStage =
                      detail.status === "closed"
                        ? "closure_and_retrospective"
                        : "pivot_and_correlation";
                    const currentIdx = HUNT_WORKFLOW_STAGES.indexOf(currentStage);
                    const isCurrent = stage === currentStage;
                    const isCompleted = idx < currentIdx;
                    const eligibleNext = isAdjacentStageTransition(currentStage, stage);
                    const label = stage
                      .split("_")
                      .map((w) => (w === "and" ? "&" : w.charAt(0).toUpperCase() + w.slice(1)))
                      .join(" ");
                    return (
                      <span
                        key={stage}
                        className="tiny-pill"
                        data-workflow-stage={stage}
                        title={
                          stage === "closure_and_retrospective"
                            ? "Requires admin/super_admin approval"
                            : eligibleNext
                              ? "Adjacent transition eligible"
                              : "Sequential stage"
                        }
                        style={
                          isCurrent
                            ? {
                                background: "rgba(6, 182, 212, 0.22)",
                                border: "1px solid #22d3ee",
                                color: "#ecfeff",
                                fontWeight: 600,
                                boxShadow: "0 0 12px rgba(34, 211, 238, 0.28)",
                              }
                            : isCompleted
                              ? {
                                  background: "rgba(16, 185, 129, 0.14)",
                                  border: "1px solid rgba(52, 211, 153, 0.45)",
                                  color: "#a7f3d0",
                                  fontWeight: 500,
                                }
                              : {
                                  background: "#0f172a",
                                  border: "1px solid rgba(148, 163, 184, 0.28)",
                                  color: "#cbd5e1",
                                  fontWeight: 500,
                                }
                        }
                      >
                        {idx + 1}. {label}
                        {isCurrent ? " •" : ""}
                      </span>
                    );
                  })}
                  {!canManage && (
                    <span className="tiny-pill">Read-only (viewer)</span>
                  )}
                </div>
              <HuntGraphCanvas
                nodes={detail.nodes}
                edges={detail.edges}
                nodesTotal={detail.nodes_total}
                truncated={detail.truncated}
                selectedNodeId={selectedNodeId}
                onSelectNode={handleSelectNode}
                onRemoveNode={canManage ? handleRemoveNode : undefined}
                onSeedFirstNode={
                  canManage
                    ? () => {
                        setInspectorOpen(true);
                        setPivotFormOpen(true);
                      }
                    : undefined
                }
              />
              </>
            ) : (
              <EmptyState
                title="Select or open a hunt case"
                description="Use + New Hunt or the Cases drawer to launch an investigation."
              />
            )}
          </div>

          {/* Bottom Tabbed Dock: Timeline, Evidence, Artifacts, Replay */}
          {detail && (
            <div className="sub-card">
              <div className="sub-card-header">
                <div className="tab-list" role="tablist" aria-label="Hunt workspace dock">
                  {(["timeline", "evidence", "artifacts", "replay"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      role="tab"
                      aria-selected={bottomTab === tab}
                      className={`tab-btn ${bottomTab === tab ? "tab-btn-active" : ""}`}
                      onClick={() => setBottomTab(tab)}
                    >
                      {tab.charAt(0).toUpperCase() + tab.slice(1)}
                    </button>
                  ))}
                </div>
                {canManage && (
                  <button
                    type="button"
                    className="btn-neon btn-neon-amber"
                    style={{ padding: "0.3rem 0.65rem", fontSize: "0.75rem" }}
                    onClick={() => {
                      setInspectorOpen(true);
                      setPivotFormOpen(true);
                    }}
                  >
                    + Add Pivot
                  </button>
                )}
              </div>

              {bottomTab === "timeline" && (
                <div className="auth-form">
                  <ul className="revision-list">
                    {detail.timeline_events.map((ev) => {
                      const isExpanded = expandedTimelineIds.includes(ev.id);
                      const hasDetails = Boolean(ev.details && ev.details.trim().length > 0);
                      return (
                        <li key={ev.id} className="revision-item" style={{ padding: "0.55rem 0.75rem" }}>
                          <div
                            style={{
                              display: "flex",
                              flexWrap: "wrap",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: "0.5rem",
                            }}
                          >
                            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0.45rem", minWidth: 0 }}>
                              <span className="tiny-pill">Step {ev.step_number}</span>
                              <span className="revision-desc" style={{ margin: 0, fontWeight: 600 }}>
                                {ev.title}
                              </span>
                              <span className="tiny-pill tiny-pill-muted">
                                {formatEventLabel(ev.event_type)}
                              </span>
                              <EpistemicBadge label={ev.epistemic_label} />
                            </div>
                            <div style={{ display: "inline-flex", alignItems: "center", gap: "0.5rem" }}>
                              <span className="revision-meta">
                                {formatAnalystTimestamp(ev.occurred_at)}
                              </span>
                              {hasDetails && (
                                <button
                                  type="button"
                                  className="action-btn action-btn-secondary action-btn-compact"
                                  aria-expanded={isExpanded}
                                  onClick={() =>
                                    setExpandedTimelineIds((prev) =>
                                      prev.includes(ev.id)
                                        ? prev.filter((id) => id !== ev.id)
                                        : [...prev, ev.id]
                                    )
                                  }
                                >
                                  {isExpanded ? "Hide" : "Details"}
                                </button>
                              )}
                            </div>
                          </div>
                          {hasDetails && isExpanded && (
                            <div
                              className="revision-meta"
                              style={{
                                marginTop: "0.45rem",
                                paddingTop: "0.4rem",
                                borderTop: "1px solid rgba(148, 163, 184, 0.18)",
                              }}
                            >
                              {ev.details}
                            </div>
                          )}
                        </li>
                      );
                    })}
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
                      <button type="submit" className="btn-neon btn-neon-cyan" disabled={busy}>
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
                          <span className="tiny-pill">{formatEventLabel(ev.collection_method)}</span>
                          {ev.is_preserved && <span className="tiny-pill">Preserved</span>}
                          <span className="revision-meta">
                            {formatAnalystTimestamp(ev.observed_at ?? ev.collected_at)}
                          </span>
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
                          {formatEventLabel(a.artifact_type)}: {a.title}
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
                          {formatEventLabel(currentReplayEvent.event_type)}
                        </span>
                        <EpistemicBadge label={currentReplayEvent.epistemic_label} />
                        <span className="revision-meta">
                          {formatAnalystTimestamp(currentReplayEvent.occurred_at)}
                        </span>
                      </div>
                      <div className="revision-desc">{currentReplayEvent.title}</div>
                      {currentReplayEvent.details && (
                        <div className="revision-meta">{currentReplayEvent.details}</div>
                      )}
                    </div>
                  ) : (
                    <p className="muted-line">No timeline events recorded yet.</p>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}

      {/* Collapsible Hunt Cases Drawer (portaled above sidebar) */}
      {casesDrawerOpen &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="slide-drawer-backdrop"
            style={{
              position: "fixed",
              inset: 0,
              zIndex: 75,
              background: "rgba(2, 6, 23, 0.72)",
              justifyContent: "flex-start",
            }}
            onClick={() => setCasesDrawerOpen(false)}
            role="presentation"
          >
            <aside
              className="slide-drawer-panel bento-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="Hunt Cases drawer"
              style={{
                position: "fixed",
                top: 0,
                left: 0,
                height: "100vh",
                width: "340px",
                maxWidth: "92vw",
                zIndex: 80,
                background:
                  document.documentElement.getAttribute("data-theme") === "light"
                    ? "#ffffff"
                    : "var(--tnx-surface, #0f172a)",
                opacity: 1,
                borderLeft: "none",
                borderRight: "1px solid var(--tnx-border, #334155)",
                boxShadow: "12px 0 32px rgba(0, 0, 0, 0.55)",
              }}
              onClick={(e) => e.stopPropagation()}
            >
            <div className="status-header">
              <h3 className="sub-card-title">Hunt Cases ({cases.length})</h3>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setCasesDrawerOpen(false)}
              >
                <IconClose size={14} />
                Close
              </button>
            </div>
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
                <option value="open">Open</option>
                <option value="active">Active</option>
                <option value="monitoring">Monitoring</option>
                <option value="closed">Closed</option>
              </select>
            </div>
            <ul className="revision-list">
              {cases.map((c) => (
                <li key={c.id} className="revision-item">
                  <button
                    type="button"
                    className={`action-btn action-btn-compact ${
                      c.id === selectedCaseId ? "" : "action-btn-secondary"
                    }`}
                    onClick={() => {
                      setSelectedCaseId(c.id);
                      setCasesDrawerOpen(false);
                    }}
                  >
                    {c.case_code}
                  </button>
                  <div className="revision-desc">{c.title}</div>
                  <div className="revision-meta">
                    {formatEventLabel(c.status)} · {c.node_count} nodes · {c.evidence_count} ev
                  </div>
                </li>
              ))}
            </ul>
          </aside>
        </div>,
          document.body
        )}

      {/* Right Slide-Over Node Inspector Drawer (portaled above fullscreen graph) */}
      {inspectorOpen &&
        detail &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="slide-drawer-backdrop"
            style={{ zIndex: 115, background: "rgba(2, 6, 23, 0.65)" }}
            onClick={() => setInspectorOpen(false)}
            role="presentation"
          >
            <aside
              className="slide-drawer-panel bento-drawer"
              style={{
                zIndex: 120,
                top: 0,
                height: "100vh",
                maxHeight: "100vh",
                opacity: 1,
                background:
                  document.documentElement.getAttribute("data-theme") === "light"
                    ? "#ffffff"
                    : "#0f172a",
                borderLeft: "1px solid var(--tnx-border, #334155)",
                boxShadow: "-12px 0 32px rgba(0, 0, 0, 0.55)",
              }}
              role="dialog"
              aria-modal="true"
              aria-label="Node Inspector drawer"
              onClick={(e) => e.stopPropagation()}
            >
            <div className="status-header">
              <h3 className="sub-card-title">Node Inspector</h3>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setInspectorOpen(false)}
                aria-label="Close inspector drawer"
              >
                <IconClose size={14} />
                Close
              </button>
            </div>

            {!selectedNode ? (
              <p className="muted-line">Select a node on the graph or add a manual pivot below.</p>
            ) : (
              <>
                <div className="flag-row">
                  <span className="tiny-pill">{formatEventLabel(selectedNode.node_type)}</span>
                  <EpistemicBadge label={selectedNode.epistemic_label} />
                  <span className="tiny-pill">Confidence: {selectedNode.confidence}%</span>
                  <span className="tiny-pill">Case Severity: {detail.priority.toUpperCase()}</span>
                  <StatusBadge
                    label={
                      selectedNode.source_name?.trim() && selectedNode.collected_at
                        ? "Provenance Verified"
                        : "Unverified"
                    }
                    tone={
                      selectedNode.source_name?.trim() && selectedNode.collected_at
                        ? "ok"
                        : "warn"
                    }
                  />
                  <StatusBadge
                    label={
                      isDefangedIndicator(selectedNode.defanged_value ?? selectedNode.label)
                        ? "Defanged OK"
                        : "Raw URL Blocked"
                    }
                    tone={
                      isDefangedIndicator(selectedNode.defanged_value ?? selectedNode.label)
                        ? "ok"
                        : "error"
                    }
                  />
                </div>
                <div className="revision-desc">
                  <strong>{selectedNode.label}</strong>
                </div>
                {selectedNode.defanged_value && (
                  <div className="masked-url-box">
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem" }}>
                      <span className="masked-label">Defanged Indicator</span>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        onClick={() => {
                          void navigator.clipboard?.writeText(selectedNode.defanged_value ?? "").catch(() => {});
                          setNotice("Copied defanged indicator.");
                        }}
                      >
                        Copy
                      </button>
                    </div>
                    <code className="masked-value">{selectedNode.defanged_value}</code>
                  </div>
                )}
                <div className="revision-meta">
                  Source: {selectedNode.source_name} · conf {selectedNode.confidence}% ·{" "}
                  {formatAnalystTimestamp(selectedNode.collected_at)}
                </div>
                {(() => {
                  const connectedEdges = detail.edges.filter(
                    (edge) =>
                      edge.source_node_id === selectedNode.id ||
                      edge.target_node_id === selectedNode.id
                  );
                  if (connectedEdges.length === 0) return null;
                  return (
                    <div className="masked-url-box" aria-label="Evidence-backed relationships">
                      <span className="masked-label">
                        Relationships ({connectedEdges.length})
                      </span>
                      <div style={{ display: "grid", gap: "0.35rem", marginTop: "0.35rem" }}>
                        {connectedEdges.map((edge) => {
                          const isOut = edge.source_node_id === selectedNode.id;
                          const peerId = isOut ? edge.target_node_id : edge.source_node_id;
                          const peer = detail.nodes.find((n) => n.id === peerId);
                          return (
                            <div
                              key={edge.id}
                              style={{
                                display: "flex",
                                flexWrap: "wrap",
                                gap: "0.35rem",
                                alignItems: "center",
                                fontSize: "0.78rem",
                              }}
                            >
                              <span className="tiny-pill">
                                {isOut ? "→" : "←"} {edge.relation_type}
                              </span>
                              <span>{peer?.label ?? peerId.slice(0, 8)}</span>
                              <EpistemicBadge label={edge.epistemic_label} />
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })()}
                {detail.evidence.length > 0 && (
                  <div className="masked-url-box" aria-label="Case evidence summary">
                    <span className="masked-label">Evidence ({detail.evidence.length})</span>
                    <div style={{ display: "grid", gap: "0.35rem", marginTop: "0.35rem" }}>
                      {detail.evidence.slice(0, 4).map((ev) => (
                        <div key={ev.id} className="revision-meta" style={{ fontSize: "0.76rem" }}>
                          <strong>{ev.title}</strong> · {ev.source_name} · conf {ev.confidence}% ·{" "}
                          {formatAnalystTimestamp(ev.observed_at ?? ev.collected_at)}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {safeExternalUrl(selectedNode.reference_url) && (
                  <a
                    href={safeExternalUrl(selectedNode.reference_url) ?? "#"}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="revision-meta"
                  >
                    External Reference ↗
                  </a>
                )}
                {canManage && (
                  <div className="action-row" style={{ flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn-neon btn-neon-cyan"
                      onClick={() => void handleLocalPivot()}
                      disabled={busy}
                    >
                      Run Local Pivot
                    </button>
                    <button
                      type="button"
                      className="btn-neon btn-neon-amber"
                      onClick={() => setPivotFormOpen((prev) => !prev)}
                    >
                      {pivotFormOpen ? "Hide Pivot Form" : "+ Add Pivot"}
                    </button>
                    <a
                      href="#/reports"
                      className="btn-neon btn-neon-emerald"
                      onClick={() => setInspectorOpen(false)}
                    >
                      Promote to Report Draft
                    </a>
                    <a
                      href="#/assets"
                      className="btn-neon btn-neon-violet"
                      onClick={() => setInspectorOpen(false)}
                    >
                      Open Watchlist
                    </a>
                    <button
                      type="button"
                      className="action-btn action-btn-compact"
                      style={{
                        background: "transparent",
                        color: "#f87171",
                        border: "1px solid rgba(239, 68, 68, 0.55)",
                      }}
                      onClick={() => handleRemoveNode(selectedNode.id)}
                    >
                      Remove Node
                    </button>
                  </div>
                )}
              </>
            )}

            {canManage && pivotFormOpen && (
              <form className="auth-form invite-block" onSubmit={(e) => void handleManualPivot(e)}>
                <h4 className="sub-card-title">Add Manual Pivot (Offline)</h4>
                <select
                  className="filter-input"
                  value={pivotType}
                  onChange={(e) => setPivotType(e.target.value)}
                >
                  <option value="domain">Domain</option>
                  <option value="ip">IP Address</option>
                  <option value="asn">ASN</option>
                  <option value="certificate">Certificate</option>
                  <option value="custom_artifact">Custom Artifact</option>
                </select>
                <select
                  className="filter-input"
                  aria-label="Relationship edge type"
                  value={pivotRelation}
                  onChange={(e) => setPivotRelation(e.target.value)}
                >
                  {relationshipEdges.map((edge) => (
                    <option key={edge} value={edge}>
                      {edge}
                    </option>
                  ))}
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
                <button type="submit" className="btn-neon btn-neon-emerald" disabled={busy}>
                  Add Hypothesis Node
                </button>
              </form>
            )}

            {detail.recommended_next_steps.length > 0 && (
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
          </aside>
        </div>,
          document.body
        )}

      {/* + New Hunt Modal (portaled directly to document.body) */}
      {newHuntOpen &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="modal-backdrop"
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
            onClick={() => setNewHuntOpen(false)}
            role="presentation"
          >
            <div
              className="hunt-modal-card"
              role="dialog"
              aria-modal="true"
              aria-label="Create new hunt case"
              style={{
                position: "relative",
                width: "100%",
                maxWidth: "620px",
                maxHeight: "85vh",
                overflowY: "auto",
                background: "#FFFFFF",
                color: "#0F172A",
                border: "1px solid #CBD5E1",
                borderRadius: "14px",
                boxShadow: "0 24px 48px rgba(15, 23, 42, 0.25)",
                padding: "24px",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="status-header" style={{ marginBottom: "16px" }}>
                <h3
                  className="sub-card-title"
                  style={{ color: "#0F172A", margin: 0, fontSize: "1.1rem", fontWeight: 700 }}
                >
                  New Hunt Case
                </h3>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  style={{ color: "#0F172A", background: "#F8FAFC", border: "1px solid #CBD5E1" }}
                  onClick={() => setNewHuntOpen(false)}
                >
                  <IconClose size={14} />
                  Close
                </button>
              </div>
              <form className="auth-form" onSubmit={(e) => void handleCreateCase(e)}>
                {seedType && seedId && (
                  <div className="flag-row">
                    <span className="tiny-pill" style={{ color: "#0F172A", background: "#F1F5F9" }}>
                      Seed: {seedType} · {seedId.slice(0, 8)}
                    </span>
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      style={{ color: "#0F172A", background: "#F8FAFC", border: "1px solid #CBD5E1" }}
                      onClick={() => {
                        setSeedType("");
                        setSeedId("");
                      }}
                    >
                      Clear
                    </button>
                  </div>
                )}
                <label className="form-field" style={{ color: "#0F172A" }}>
                  <span style={{ color: "#0F172A", fontWeight: 600 }}>Hunt Title</span>
                  <input
                    type="text"
                    className="filter-input"
                    style={{ background: "#F8FAFC", color: "#0F172A", border: "1px solid #CBD5E1" }}
                    placeholder="Hunt title"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                    required
                  />
                </label>
                <label className="form-field" style={{ color: "#0F172A" }}>
                  <span style={{ color: "#0F172A", fontWeight: 600 }}>Initial Hypothesis</span>
                  <input
                    type="text"
                    className="filter-input"
                    style={{ background: "#F8FAFC", color: "#0F172A", border: "1px solid #CBD5E1" }}
                    placeholder="Initial hypothesis"
                    value={newHypothesis}
                    onChange={(e) => setNewHypothesis(e.target.value)}
                  />
                </label>
                <button
                  type="submit"
                  className="action-btn"
                  style={{ background: "#0F766E", color: "#FFFFFF", border: "none", fontWeight: 600 }}
                  disabled={busy}
                >
                  Open Hunt Case
                </button>
              </form>
            </div>
          </div>,
          document.body
        )}
    
      {/* Investigation Notes, Findings & AI Assist */}
      <div className="mt-4">
        <AnalystNotebook
          contextKey={`hunt::${detail?.id ?? "workspace"}`}
          contextLabel={detail ? `Hunt Case · ${huntStage.toUpperCase()}` : "Threat Hunting Room"}
          evidenceText={
            selectedNode
              ? `Selected Node: ${selectedNode.label} (${selectedNode.node_type})\nDefanged: ${selectedNode.defanged_value ?? "N/A"}\nConfidence: ${selectedNode.confidence}\nEpistemic: ${selectedNode.epistemic_label}`
              : `Active Hunt Stage: ${huntStage}\nNodes in canvas: ${detail?.nodes.length ?? 0}\nEdges in canvas: ${detail?.edges.length ?? 0}`
          }
          onSendToReport={() => {
            globalThis.location.hash = "#/reports";
          }}
        />
      </div>
    </section>
  );
}
