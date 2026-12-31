import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { createPortal } from "react-dom";
import { EpistemicBadge, TlpBadge } from "../../components/ui/Badge";
import { EmptyState, ErrorBanner } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type WorkflowStatus = "draft" | "reviewed" | "approved" | "superseded";
type Classification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type EpistemicLabel =
  | "observed_fact"
  | "source_claim"
  | "analyst_assessment"
  | "hypothesis"
  | "not_established";
type VisualStyle = "monochrome_print" | "color_ops";
type ArtifactType = "yara" | "sigma" | "snort" | "hunt_query";

interface TemplateInfo {
  key: string;
  name: string;
  category: string;
  description: string;
  recommended_contexts: string[];
  default_visuals: Record<string, unknown>;
  section_count: number;
}

interface ReportSection {
  id: string;
  key: string;
  heading: string;
  body: string;
  epistemic_label: EpistemicLabel;
  enabled: boolean;
  order: number;
}

interface DetectionArtifact {
  id: string;
  artifact_type: ArtifactType;
  title: string;
  rule_body: string;
  epistemic_label: "analyst_assessment" | "hypothesis";
  notes: string | null;
}

interface ReportEvidence {
  id: string;
  citation_key: string;
  entity_type: string;
  title_snapshot: string;
  source_name_snapshot: string;
  reference_url_snapshot: string | null;
  defanged_indicator_snapshot: string | null;
  observed_at_snapshot: string | null;
  collected_at_snapshot: string;
  epistemic_label: string;
  confidence: number;
  excerpt: string | null;
}

interface ReportSummary {
  id: string;
  parent_report_id: string | null;
  report_number: string;
  template_key: string;
  title: string;
  subtitle: string | null;
  workflow_status: WorkflowStatus;
  version_number: number;
  classification: Classification;
  confidence: number;
  epistemic_label: EpistemicLabel;
  source_context_type: string;
  source_context_id: string | null;
  is_preserved: boolean;
  evidence_count: number;
  export_count: number;
  updated_at: string;
}

interface ReportDetail extends ReportSummary {
  handling_note: string | null;
  review_notes: string | null;
  reviewed_at: string | null;
  approved_at: string | null;
  sections: ReportSection[];
  detection_artifacts: DetectionArtifact[];
  visuals_config: {
    style?: VisualStyle;
    show_process_flow?: boolean;
    show_source_coverage?: boolean;
    [k: string]: unknown;
  };
  evidence_links: ReportEvidence[];
  versions: Array<{
    id: string;
    version_number: number;
    workflow_status: string;
    snapshot_sha256: string;
    change_summary: string | null;
    created_at: string;
  }>;
  export_jobs: Array<{
    id: string;
    version_number: number;
    export_format: string;
    visual_style: string;
    status: string;
    filename: string;
    sha256_checksum: string | null;
    file_size_bytes: number;
    exported_at: string;
  }>;
  visuals_data: {
    has_evidence: boolean;
    evidence_count: number;
    process_flow_nodes: Array<{ label: string; key: string }>;
    source_coverage: Array<{ label: string; count: number }>;
  };
}

interface ReportCounts {
  total: number;
  draft: number;
  reviewed: number;
  approved: number;
  superseded: number;
  total_exports: number;
}

interface ReportsViewProps {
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

function parseHashContext(): { contextType: string; contextId: string } {
  const hash = globalThis.location.hash || "";
  const idx = hash.indexOf("?");
  if (idx === -1) return { contextType: "blank", contextId: "" };
  const params = new URLSearchParams(hash.slice(idx + 1));
  return {
    contextType: params.get("context") || "blank",
    contextId: params.get("id") || "",
  };
}

export function ReportsView({ currentUser, csrfToken }: ReportsViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [templates, setTemplates] = useState<TemplateInfo[]>([]);
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [counts, setCounts] = useState<ReportCounts>({
    total: 0,
    draft: 0,
    reviewed: 0,
    approved: 0,
    superseded: 0,
    total_exports: 0,
  });
  const [selectedId, setSelectedId] = useState("");
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const [galleryOpen, setGalleryOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<"editor" | "evidence" | "artifacts" | "preview">(
    "editor"
  );
  const [fullScreenEditor, setFullScreenEditor] = useState(false);
  const [studioSearch, setStudioSearch] = useState("");
  const [visualStyle, setVisualStyle] = useState<VisualStyle>("monochrome_print");

  // Create form
  const initialCtx = parseHashContext();
  const [newTemplate, setNewTemplate] = useState("daily_weekly_brief");
  const [templateLevelFilter, setTemplateLevelFilter] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ReportSummary | null>(null);
  const [newTitle, setNewTitle] = useState("");
  const [newCtxType] = useState(initialCtx.contextType);
  const [newCtxId] = useState(initialCtx.contextId);
  const [newTlp] = useState<Classification>("tlp_amber");

  // Editable sections & artifacts
  const [draftSections, setDraftSections] = useState<ReportSection[]>([]);
  const [draftArtifacts, setDraftArtifacts] = useState<DetectionArtifact[]>([]);
  const [artType, setArtType] = useState<ArtifactType>("sigma");
  const [artTitle, setArtTitle] = useState("");
  const [artBody, setArtBody] = useState("");

  // Evidence form
  const [evTitle, setEvTitle] = useState("");
  const [evSource, setEvSource] = useState("");
  const [evUrl, setEvUrl] = useState("");
  const [evDefanged, setEvDefanged] = useState("");

  // Workflow note
  const [reviewNotes, setReviewNotes] = useState("");

  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadAll = useCallback(async () => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [tplResp, rptResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/reports/templates`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/reports`, { credentials: "include" }),
      ]);
      if (!tplResp.ok || !rptResp.ok) {
        throw new Error(`Failed to load report studio (${tplResp.status}/${rptResp.status}).`);
      }
      const tplData = (await tplResp.json()) as TemplateInfo[];
      const rptData = (await rptResp.json()) as {
        items: ReportSummary[];
        counts: ReportCounts;
      };
      if (!isMountedRef.current) return;
      setTemplates(tplData);
      setReports(rptData.items);
      setCounts(rptData.counts);
      setSelectedId((prev) =>
        prev && rptData.items.some((r) => r.id === prev) ? prev : (rptData.items[0]?.id ?? "")
      );
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to load report studio.");
    }
  }, [currentUser]);

  const loadDetail = useCallback(
    async (reportId: string) => {
      if (!currentUser || !reportId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${reportId}`, {
          credentials: "include",
        });
        if (!resp.ok) throw new Error(`Failed to load report detail (HTTP ${resp.status}).`);
        const data = (await resp.json()) as ReportDetail;
        if (!isMountedRef.current) return;
        setDetail(data);
        setDraftSections(data.sections);
        setDraftArtifacts(data.detection_artifacts);
        setVisualStyle(data.visuals_config?.style ?? "monochrome_print");
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setDetail(null);
        setErrorMessage(err instanceof Error ? err.message : "Failed to load report.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
    else setDetail(null);
  }, [selectedId, loadDetail]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          template_key: newTemplate,
          title: newTitle.trim() || null,
          classification: newTlp,
          source_context_type: newCtxType,
          source_context_id: newCtxId.trim() || null,
        }),
      });
      const body = (await resp.json().catch(() => null)) as
        | ReportSummary
        | { detail?: string }
        | null;
      if (!resp.ok) {
        throw new Error(
          (body && "detail" in body && body.detail) || `Create failed (HTTP ${resp.status}).`
        );
      }
      const created = body as ReportSummary;
      if (!isMountedRef.current) return;
      setNotice(`Created draft ${created.report_number} v${created.version_number}.`);
      setNewTitle("");
      setSelectedId(created.id);
      setFullScreenEditor(true);
      if (typeof globalThis.scrollTo === "function") {
        globalThis.scrollTo({ top: 0, behavior: "smooth" });
      }
      await loadAll();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Create report failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleSaveContent = async () => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${detail.id}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          sections: draftSections.map((s, idx) => ({ ...s, order: idx })),
          detection_artifacts: draftArtifacts,
          visuals_config: {
            ...detail.visuals_config,
            style: visualStyle,
            show_process_flow: true,
            show_source_coverage: true,
          },
        }),
      });
      const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
      if (!resp.ok) throw new Error(body?.detail || `Save failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice("Report draft saved.");
      await Promise.all([loadDetail(detail.id), loadAll()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save report.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleMoveSection = (index: number, delta: number) => {
    const nextIdx = index + delta;
    if (nextIdx < 0 || nextIdx >= draftSections.length) return;
    const copy = [...draftSections];
    const [moved] = copy.splice(index, 1);
    copy.splice(nextIdx, 0, moved);
    setDraftSections(copy.map((s, idx) => ({ ...s, order: idx })));
  };

  const handleAddArtifact = () => {
    if (!artTitle.trim() || !artBody.trim()) return;
    setDraftArtifacts((prev) => [
      ...prev,
      {
        id: `art-${Date.now()}`,
        artifact_type: artType,
        title: artTitle.trim(),
        rule_body: artBody,
        epistemic_label: "hypothesis",
        notes: null,
      },
    ]);
    setArtTitle("");
    setArtBody("");
  };

  const handleAddEvidence = async (e: FormEvent) => {
    e.preventDefault();
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${detail.id}/evidence`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          entity_type: "external_reference",
          title_snapshot: evTitle.trim(),
          source_name_snapshot: evSource.trim(),
          reference_url_snapshot: evUrl.trim() || null,
          defanged_indicator_snapshot: evDefanged.trim() || null,
          epistemic_label: "source_claim",
          confidence: 60,
        }),
      });
      const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
      if (!resp.ok) throw new Error(body?.detail || `Attach failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setEvTitle("");
      setEvSource("");
      setEvUrl("");
      setEvDefanged("");
      setNotice("Evidence citation attached.");
      await Promise.all([loadDetail(detail.id), loadAll()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to attach evidence.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleWorkflow = async (targetStatus: "reviewed" | "approved") => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${detail.id}/workflow`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          target_status: targetStatus,
          review_notes: reviewNotes.trim() || null,
        }),
      });
      const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
      if (!resp.ok) throw new Error(body?.detail || `Workflow failed (HTTP ${resp.status}).`);
      if (!isMountedRef.current) return;
      setNotice(`Report moved to ${targetStatus}.`);
      setReviewNotes("");
      await Promise.all([loadDetail(detail.id), loadAll()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Workflow transition failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleFork = async () => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${detail.id}/fork`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ change_summary: "Forked for revision" }),
      });
      const body = (await resp.json().catch(() => null)) as
        | ReportSummary
        | { detail?: string }
        | null;
      if (!resp.ok) {
        throw new Error(
          (body && "detail" in body && body.detail) || `Fork failed (HTTP ${resp.status}).`
        );
      }
      const forked = body as ReportSummary;
      if (!isMountedRef.current) return;
      setNotice(`Forked new draft ${forked.report_number} v${forked.version_number}.`);
      setSelectedId(forked.id);
      await loadAll();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Fork failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleExport = async (format: "docx" | "pdf" | "html") => {
    if (!csrfToken || !detail) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${detail.id}/export`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ format, visual_style: visualStyle }),
      });
      if (!resp.ok) {
        const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail || `Export failed (HTTP ${resp.status}).`);
      }
      const blob = await resp.blob();
      const disp = resp.headers.get("Content-Disposition") ?? "";
      const match = /filename="([^"]+)"/.exec(disp);
      const fname = match?.[1] ?? `${detail.report_number}.${format}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      if (!isMountedRef.current) return;
      setNotice(`Exported ${fname} (${format.toUpperCase()}).`);
      await Promise.all([loadDetail(detail.id), loadAll()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Export failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const isLocked = detail?.workflow_status === "approved" || detail?.workflow_status === "superseded";
  const handleBriefingExport = async (kind: "docx" | "svg") => {
    if (!detail || !csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const endpoint =
        kind === "docx"
          ? `${apiBaseUrl}/reports/${detail.id}/export-docx`
          : `${apiBaseUrl}/reports/${detail.id}/kill-chain-svg`;
      const resp = await globalThis.fetch(endpoint, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify(
          kind === "docx"
            ? { geo_tier: "P1_INDIA", include_amber: false }
            : { steps: ["1. Intake", "2. Triage", "3. Hunt", "4. Assess", "5. Report"] }
        ),
      });
      if (!resp.ok) {
        const body = (await resp.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail || `Briefing export failed (HTTP ${resp.status}).`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download =
        kind === "docx"
          ? `${detail.report_number}-briefing.docx`
          : `${detail.report_number}-kill-chain.svg`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(
        kind === "docx"
          ? `Exported editable briefing ${detail.report_number}-briefing.docx.`
          : `Exported B/W kill-chain ${detail.report_number}-kill-chain.svg.`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Briefing export failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteReport = async (report: ReportSummary) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Please refresh your session.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/reports/${report.id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok && resp.status !== 204) {
        const body = await resp.json().catch(() => null);
        const msg =
          body && typeof body === "object" && "detail" in body
            ? String((body as { detail: unknown }).detail)
            : `Failed to delete report (HTTP ${resp.status}).`;
        throw new Error(msg);
      }
      if (!isMountedRef.current) return;
      setDeleteTarget(null);
      setReports((prev) => prev.filter((item) => item.id !== report.id));
      if (selectedId === report.id) {
        setSelectedId("");
        setDetail(null);
        setFullScreenEditor(false);
      }
      setNotice(`Deleted report "${report.title}".`);
      await loadAll();
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(err instanceof Error ? err.message : "Failed to delete report.");
      }
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const canExportThis = detail
    ? canManage || detail.workflow_status === "approved"
    : false;
  const strokeCol = visualStyle === "color_ops" ? "#0F766E" : "#111827";

  return (
    <section className="status-card" aria-labelledby="reports-heading">
      <div className="status-header">
        <div>
          <h2 id="reports-heading" className="panel-title">
            Threat Report Studio (M36 + M37)
          </h2>
          <p className="panel-subtitle">
            16-template grounded CTI report workbench with epistemic labeling, provenance ledger,
            detection drafts, and unlocked DOCX / PDF / HTML exports.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {detail && (
              <button
                type="button"
                className="btn-neon btn-neon-cyan"
                style={{ padding: "0.35rem 0.75rem", fontSize: "0.78rem" }}
                onClick={() => setFullScreenEditor((v) => !v)}
              >
                {fullScreenEditor ? "← Back to Reports" : "Open Full-Screen Editor"}
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => void loadAll()}
            >
              Refresh
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <EmptyState title="Sign in required" description="Sign in to open Report Studio." />
      )}
      {errorMessage && <ErrorBanner message={errorMessage} />}
      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div
            className="flex flex-wrap items-center gap-3 rounded-xl border border-white/10 bg-slate-950/45 px-3.5 py-2 text-xs backdrop-blur-md"
            aria-label="Report Studio summary"
          >
            <span className="text-slate-300">
              Total: <strong className="text-cyan-300">{counts.total}</strong>
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-300">
              Draft: <strong className="text-slate-100">{counts.draft}</strong>
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-300">
              In Review: <strong className="text-amber-300">{counts.reviewed}</strong>
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-300">
              Approved: <strong className="text-emerald-300">{counts.approved}</strong>
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-300">
              Exports: <strong className="text-violet-300">{counts.total_exports}</strong>
            </span>
          </div>

          {canManage && (
            <form className="sub-card auth-form" onSubmit={(e) => void handleCreate(e)}>
              <div className="sub-card-header" style={{ marginBottom: galleryOpen ? "0.5rem" : 0 }}>
                <h3 className="sub-card-title">Create Report from Template Gallery ({templates.length} templates)</h3>
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  onClick={() => setGalleryOpen((prev) => !prev)}
                >
                  {galleryOpen ? "Hide Gallery" : "+ New Report"}
                </button>
              </div>
              {galleryOpen && (
                <>
              <div className="flag-row" role="group" aria-label="CTI report levels" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "0.35rem" }}>
                  {(["Strategic", "Operational", "Tactical", "Technical", "All"] as const).map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      className={`tab-btn ${templateLevelFilter === lvl ? "tab-btn-active" : ""}`}
                      onClick={() =>
                        setTemplateLevelFilter((prev) => (prev === lvl ? null : lvl))
                      }
                    >
                      {lvl}
                    </button>
                  ))}
                  {templateLevelFilter !== null && (
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setTemplateLevelFilter(null)}
                    >
                      Close ✕
                    </button>
                  )}
                </div>
                <input
                  type="search"
                  className="filter-input"
                  style={{ maxWidth: "220px" }}
                  placeholder="Search templates..."
                  aria-label="Search templates"
                  value={studioSearch}
                  onChange={(e) => {
                    setStudioSearch(e.target.value);
                    if (e.target.value.trim() && templateLevelFilter === null) {
                      setTemplateLevelFilter("All");
                    }
                  }}
                />
              </div>
              {templateLevelFilter !== null && (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                    gap: "0.55rem",
                    marginTop: "0.45rem",
                  }}
                  aria-label="Compact template cards"
                >
                  {templates
                    .filter(
                      (t) =>
                        templateLevelFilter === "All" || t.category === templateLevelFilter
                    )
                    .filter(
                      (t) =>
                        !studioSearch.trim() ||
                        t.name.toLowerCase().includes(studioSearch.trim().toLowerCase()) ||
                        t.category.toLowerCase().includes(studioSearch.trim().toLowerCase())
                    )
                    .map((t) => {
                      const audience =
                        t.category === "Strategic"
                          ? "CISO / Leadership"
                          : t.category === "Tactical"
                            ? "SOC / Detection"
                            : t.category === "Technical"
                              ? "IR / Vulnerability"
                              : "CTI Operations";
                      return (
                        <div
                          key={t.key}
                          className="invite-block"
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            justifyContent: "space-between",
                            gap: "0.35rem",
                            padding: "0.6rem 0.7rem",
                          }}
                        >
                          <div>
                            <div className="mono-strong" style={{ fontSize: "0.82rem" }}>
                              {t.name}
                            </div>
                            <div className="flag-row" style={{ marginTop: "0.25rem" }}>
                              <span className="tiny-pill tiny-pill-muted">{t.category}</span>
                              <span className="revision-meta">{audience}</span>
                            </div>
                          </div>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => {
                              setNewTemplate(t.key);
                              setNewTitle(t.name);
                              setTemplateLevelFilter(null);
                              setFullScreenEditor(true);
                            }}
                          >
                            Use Template
                          </button>
                        </div>
                      );
                    })}
                </div>
              )}
              <div className="action-row" style={{ marginTop: "0.35rem" }}>
                <button type="submit" className="action-btn" disabled={busy}>
                  Create Report Draft
                </button>
              </div>
                            </>
              )}
            </form>
          )}

          <div>
            <div className="sub-card">
              <h3 className="sub-card-title">Reports ({reports.length})</h3>
              {reports.length === 0 ? (
                <p className="muted-line">No reports created yet.</p>
              ) : (
                <ul className="revision-list">
                  {reports.map((r) => (
                    <li key={r.id} className="revision-item">
                      <div className="revision-top" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: "0.4rem" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexWrap: "wrap" }}>
                          <span className="mono-strong">{r.title}</span>
                          <TlpBadge level={r.classification} />
                          <span className="tiny-pill tiny-pill-muted">{r.workflow_status}</span>
                        </div>
                        <div style={{ display: "flex", gap: "0.3rem" }}>
                          <button
                            type="button"
                            className={`action-btn action-btn-compact ${
                              r.id === selectedId ? "" : "action-btn-secondary"
                            }`}
                            onClick={() => {
                              setSelectedId(r.id);
                              setFullScreenEditor(true);
                            }}
                          >
                            Open / Edit
                          </button>
                          {canManage && r.workflow_status === "draft" && (
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              onClick={() => setDeleteTarget(r)}
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="revision-meta">
                        {r.template_key} · {r.evidence_count} citations · {r.export_count} exports
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {fullScreenEditor &&
            detail &&
            createPortal(
              <div
                role="dialog"
                aria-modal="true"
                aria-label={`${detail.title} Report Workbench`}
                style={{
                  position: "fixed",
                  inset: 0,
                  zIndex: 9500,
                  overflow: "hidden",
                  display: "flex",
                  flexDirection: "column",
                  background: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                }}
              >
                <div
                  style={{
                    height: "60px",
                    flexShrink: 0,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "1rem",
                    padding: "0 20px",
                    borderBottom: "1px solid var(--border-subtle)",
                    background: "var(--bg-surface)",
                    backdropFilter: "blur(8px)",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", minWidth: 0 }}>
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => setFullScreenEditor(false)}
                    >
                      ← Back to Reports
                    </button>
                    <span
                      className="mono-strong"
                      style={{
                        whiteSpace: "nowrap",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      {detail.title}
                    </span>
                    <TlpBadge level={detail.classification} />
                    <span className="tiny-pill">{detail.workflow_status}</span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", flexShrink: 0 }}>
                    {canExportThis && (
                      <>
                        <button
                          type="button"
                          className="action-btn action-btn-compact"
                          onClick={() => void handleExport("docx")}
                          disabled={busy}
                        >
                          Export DOCX
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          onClick={() => void handleExport("pdf")}
                          disabled={busy}
                        >
                          Export PDF
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          onClick={() => void handleExport("html")}
                          disabled={busy}
                        >
                          Export HTML
                        </button>
                      </>
                    )}
                  </div>
                </div>
                <div style={{ flex: 1, overflowY: "auto", padding: "24px" }}>
                  <div className="sub-card" style={{ maxWidth: "1200px", margin: "0 auto" }}>
                    <div className="sub-card-header">
                      <div>
                        <h3 className="sub-card-title">
                          {detail.title} ({detail.report_number} v{detail.version_number})
                        </h3>
                        <div className="flag-row" style={{ marginTop: "0.25rem" }}>
                          <TlpBadge level={detail.classification} />
                          <EpistemicBadge label={detail.epistemic_label} />
                          <span className="tiny-pill">{detail.workflow_status}</span>
                      </div>
                    </div>
                    <select
                      className="filter-input compact-select"
                      aria-label="Visual style"
                      value={visualStyle}
                      onChange={(e) => setVisualStyle(e.target.value as VisualStyle)}
                    >
                      <option value="monochrome_print">B&amp;W Print</option>
                      <option value="color_ops">Color Ops</option>
                    </select>
                  </div>

                  <div className="tab-list" role="tablist">
                    {(["editor", "evidence", "artifacts", "preview"] as const).map((tab) => (
                      <button
                        key={tab}
                        type="button"
                        role="tab"
                        aria-selected={activeTab === tab}
                        className={`tab-btn ${activeTab === tab ? "tab-btn-active" : ""}`}
                        onClick={() => setActiveTab(tab)}
                      >
                        {tab.toUpperCase()}
                      </button>
                    ))}
                  </div>

                  {activeTab === "editor" && (
                    <div className="auth-form">
                      {isLocked && (
                        <div className="info-box">
                          Approved/superseded report is immutable. Fork a new version to make edits.
                        </div>
                      )}
                      {draftSections.map((sec, idx) => (
                        <div key={sec.id} className="revision-item">
                          <div className="revision-top">
                            <input
                              type="checkbox"
                              checked={sec.enabled}
                              disabled={!canManage || isLocked}
                              aria-label={`Enable ${sec.heading}`}
                              onChange={(e) =>
                                setDraftSections((prev) =>
                                  prev.map((s, i) =>
                                    i === idx ? { ...s, enabled: e.target.checked } : s
                                  )
                                )
                              }
                            />
                            <input
                              type="text"
                              className="filter-input"
                              value={sec.heading}
                              disabled={!canManage || isLocked}
                              onChange={(e) =>
                                setDraftSections((prev) =>
                                  prev.map((s, i) =>
                                    i === idx ? { ...s, heading: e.target.value } : s
                                  )
                                )
                              }
                            />
                            <select
                              className="filter-input compact-select"
                              value={sec.epistemic_label}
                              disabled={!canManage || isLocked}
                              onChange={(e) =>
                                setDraftSections((prev) =>
                                  prev.map((s, i) =>
                                    i === idx
                                      ? { ...s, epistemic_label: e.target.value as EpistemicLabel }
                                      : s
                                  )
                                )
                              }
                            >
                              <option value="observed_fact">Observed Fact</option>
                              <option value="source_claim">Source Claim</option>
                              <option value="analyst_assessment">Analyst Assessment</option>
                              <option value="hypothesis">Hypothesis</option>
                              <option value="not_established">Not Established</option>
                            </select>
                            {canManage && !isLocked && (
                              <>
                                <button
                                  type="button"
                                  className="action-btn action-btn-secondary action-btn-compact"
                                  onClick={() => handleMoveSection(idx, -1)}
                                  disabled={idx === 0}
                                >
                                  Up
                                </button>
                                <button
                                  type="button"
                                  className="action-btn action-btn-secondary action-btn-compact"
                                  onClick={() => handleMoveSection(idx, 1)}
                                  disabled={idx === draftSections.length - 1}
                                >
                                  Down
                                </button>
                              </>
                            )}
                          </div>
                          <textarea
                            className="filter-input"
                            rows={3}
                            value={sec.body}
                            disabled={!canManage || isLocked}
                            onChange={(e) =>
                              setDraftSections((prev) =>
                                prev.map((s, i) => (i === idx ? { ...s, body: e.target.value } : s))
                              )
                            }
                          />
                        </div>
                      ))}
                      {canManage && !isLocked && (
                        <div className="action-row">
                          <button
                            type="button"
                            className="action-btn"
                            disabled={busy}
                            onClick={() => void handleSaveContent()}
                          >
                            Save Draft
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {activeTab === "evidence" && (
                    <div className="auth-form">
                      {detail.evidence_links.length === 0 ? (
                        <p className="muted-line">No provenance citations attached yet.</p>
                      ) : (
                        <ul className="revision-list">
                          {detail.evidence_links.map((ev) => {
                            const safeRef = safeExternalUrl(ev.reference_url_snapshot);
                            return (
                              <li key={ev.id} className="revision-item">
                                <div className="revision-top">
                                  <span className="tiny-pill">{ev.citation_key}</span>
                                  <EpistemicBadge label={ev.epistemic_label} />
                                  <span className="revision-meta">{ev.source_name_snapshot}</span>
                                </div>
                                <div className="revision-desc">{ev.title_snapshot}</div>
                                {ev.defanged_indicator_snapshot && (
                                  <div className="mono-strong">
                                    {ev.defanged_indicator_snapshot}
                                  </div>
                                )}
                                {safeRef && (
                                  <a
                                    href={safeRef}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="revision-meta"
                                  >
                                    External Reference
                                  </a>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                      {canManage && !isLocked && (
                        <form onSubmit={(e) => void handleAddEvidence(e)} className="auth-form">
                          <div className="filter-row">
                            <input
                              type="text"
                              className="filter-input"
                              placeholder="Citation Title"
                              value={evTitle}
                              onChange={(e) => setEvTitle(e.target.value)}
                              required
                            />
                            <input
                              type="text"
                              className="filter-input"
                              placeholder="Source Name"
                              value={evSource}
                              onChange={(e) => setEvSource(e.target.value)}
                              required
                            />
                            <input
                              type="url"
                              className="filter-input"
                              placeholder="Reference URL (optional)"
                              value={evUrl}
                              onChange={(e) => setEvUrl(e.target.value)}
                            />
                            <input
                              type="text"
                              className="filter-input"
                              placeholder="Defanged IOC (optional)"
                              value={evDefanged}
                              onChange={(e) => setEvDefanged(e.target.value)}
                            />
                          </div>
                          <button type="submit" className="action-btn action-btn-compact" disabled={busy}>
                            Add Citation
                          </button>
                        </form>
                      )}
                    </div>
                  )}

                  {activeTab === "artifacts" && (
                    <div className="auth-form">
                      {draftArtifacts.length === 0 ? (
                        <p className="muted-line">No YARA/Sigma/Snort/Hunt query drafts attached.</p>
                      ) : (
                        draftArtifacts.map((art, idx) => (
                          <div key={art.id} className="revision-item">
                            <div className="revision-top">
                              <span className="tiny-pill">{art.artifact_type.toUpperCase()}</span>
                              <span className="tiny-pill tiny-pill-muted">Analyst Draft</span>
                              <strong>{art.title}</strong>
                              {canManage && !isLocked && (
                                <button
                                  type="button"
                                  className="action-btn action-btn-secondary action-btn-compact"
                                  onClick={() =>
                                    setDraftArtifacts((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                >
                                  Remove
                                </button>
                              )}
                            </div>
                            <pre className="masked-value" style={{ whiteSpace: "pre-wrap" }}>
                              {art.rule_body}
                            </pre>
                          </div>
                        ))
                      )}
                      {canManage && !isLocked && (
                        <div className="auth-form">
                          <div className="filter-row">
                            <select
                              className="filter-input"
                              value={artType}
                              onChange={(e) => setArtType(e.target.value as ArtifactType)}
                            >
                              <option value="sigma">Sigma</option>
                              <option value="yara">YARA</option>
                              <option value="snort">Snort</option>
                              <option value="hunt_query">Hunt Query</option>
                            </select>
                            <input
                              type="text"
                              className="filter-input"
                              placeholder="Rule Title"
                              value={artTitle}
                              onChange={(e) => setArtTitle(e.target.value)}
                            />
                          </div>
                          <textarea
                            className="filter-input"
                            rows={3}
                            placeholder="Plain-text detection rule draft..."
                            value={artBody}
                            onChange={(e) => setArtBody(e.target.value)}
                          />
                          <div className="action-row">
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              onClick={handleAddArtifact}
                            >
                              Add Detection Draft
                            </button>
                            <button
                              type="button"
                              className="action-btn action-btn-compact"
                              onClick={() => void handleSaveContent()}
                              disabled={busy}
                            >
                              Save Draft
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {activeTab === "preview" && (
                    <div className="auth-form">
                      <svg
                        viewBox="0 0 720 84"
                        width="100%"
                        role="img"
                        aria-label="Linear analysis flow"
                      >
                        {detail.visuals_data.process_flow_nodes.map((node, i, arr) => {
                          const w = Math.floor((700 - (arr.length - 1) * 14) / Math.max(arr.length, 1));
                          const x = 10 + i * (w + 14);
                          return (
                            <g key={node.key}>
                              <rect
                                x={x}
                                y={12}
                                width={w}
                                height={56}
                                rx={5}
                                fill={visualStyle === "color_ops" ? "#F0FDFA" : "#F8FAFC"}
                                stroke={strokeCol}
                                strokeWidth={1.5}
                              />
                              <text x={x + 8} y={32} fontSize={10} fontWeight={700} fill={strokeCol}>
                                {i + 1}.
                              </text>
                              <text x={x + 8} y={52} fontSize={11} fill="#0F172A">
                                {node.label.slice(0, 18)}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                      <div className="muted-line">
                        {detail.visuals_data.has_evidence
                          ? `${detail.visuals_data.evidence_count} evidence citations attached.`
                          : "Not Established — Insufficient Evidence"}
                      </div>
                    </div>
                  )}

                  <div className="invite-block auth-form">
                    <h4 className="sub-card-title">Workflow &amp; Export</h4>
                    {canManage && (
                      <div className="action-row">
                        <input
                          type="text"
                          className="filter-input"
                          placeholder="Review notes (required for analyst approval)"
                          value={reviewNotes}
                          onChange={(e) => setReviewNotes(e.target.value)}
                          style={{ flex: "1 1 12rem" }}
                        />
                        {detail.workflow_status === "draft" && (
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => void handleWorkflow("reviewed")}
                            disabled={busy}
                          >
                            Mark Reviewed
                          </button>
                        )}
                        {detail.workflow_status === "reviewed" && (
                          <button
                            type="button"
                            className="action-btn action-btn-compact"
                            onClick={() => void handleWorkflow("approved")}
                            disabled={busy}
                          >
                            Approve Report
                          </button>
                        )}
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          onClick={() => void handleFork()}
                          disabled={busy}
                        >
                          Fork New Version
                        </button>
                      </div>
                    )}

                    <div className="action-row">
                      {canExportThis ? (
                        <>
                          <button
                            type="button"
                            className="action-btn action-btn-compact"
                            onClick={() => void handleExport("docx")}
                            disabled={busy}
                          >
                            Export DOCX
                          </button>
                          <span className="revision-meta" title="Raw malicious URLs are defanged automatically before export.">
                            Defanged-safe output
                          </span>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => void handleExport("pdf")}
                            disabled={busy}
                          >
                            Export PDF
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            onClick={() => void handleExport("html")}
                            disabled={busy}
                          >
                            Export HTML
                          </button>
                          {canManage && (
                            <>
                              <button
                                type="button"
                                className="action-btn action-btn-secondary action-btn-compact"
                                onClick={() => void handleBriefingExport("docx")}
                                disabled={busy}
                              >
                                Briefing DOCX
                              </button>
                              <button
                                type="button"
                                className="action-btn action-btn-secondary action-btn-compact"
                                onClick={() => void handleBriefingExport("svg")}
                                disabled={busy}
                              >
                                Kill-Chain SVG
                              </button>
                            </>
                          )}
                        </>
                      ) : (
                        <span className="muted-line">
                          Viewers may only export approved reports.
                        </span>
                      )}
                    </div>

                    {detail.export_jobs.length > 0 && (
                      <div className="table-scroll">
                        <table className="schema-table">
                          <thead>
                            <tr>
                              <th>File</th>
                              <th>Format</th>
                              <th>Style</th>
                              <th>Bytes</th>
                              <th>SHA-256</th>
                            </tr>
                          </thead>
                          <tbody>
                            {detail.export_jobs.slice(0, 5).map((j) => (
                              <tr key={j.id}>
                                <td>{j.filename}</td>
                                <td>{j.export_format.toUpperCase()}</td>
                                <td>{j.visual_style}</td>
                                <td>{j.file_size_bytes}</td>
                                <td className="mono-strong">
                                  {(j.sha256_checksum ?? "").slice(0, 12)}...
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                  </div>
                </div>
              </div>,
              document.body
            )}
        </>
      )}
      {deleteTarget &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm report deletion"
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
            onClick={() => setDeleteTarget(null)}
          >
            <div
              className="sub-card"
              style={{
                position: "relative",
                width: "100%",
                maxWidth: "460px",
                padding: "1.25rem",
                gap: "0.75rem",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <h3 className="sub-card-title">Delete Report Draft?</h3>
              <p className="muted-line">
                Are you sure you want to permanently delete <strong>{deleteTarget.title}</strong>?
                This action cannot be undone.
              </p>
              <div className="action-row" style={{ justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="action-btn action-btn-secondary"
                  onClick={() => setDeleteTarget(null)}
                  disabled={busy}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleDeleteReport(deleteTarget)}
                  disabled={busy}
                >
                  {busy ? "Deleting..." : "Confirm Delete"}
                </button>
              </div>
            </div>
          </div>,
          document.body
        )}
    
      <div className="mt-4">
        <AnalystNotebook
          contextKey="reports::workbench"
          contextLabel="Report Studio Notes"
          compact={true}
          onSendToReport={() => {
            globalThis.location.hash = "#/reports";
          }}
        />
      </div>
    </section>
  );
}
