import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";
import { ChatWorkbench } from "./ChatWorkbench";
import { CtiAssessmentPanel } from "./CtiAssessmentPanel";
import type { CtiAssessmentData } from "./CtiAssessmentPanel";
import { EvidenceGroundedPanel } from "./EvidenceGroundedPanel";
import type { EvidenceGroundedData } from "./EvidenceGroundedPanel";
import { HuntingHypothesisPanel } from "./HuntingHypothesisPanel";
import type { HuntingHypothesisOutputData } from "./HuntingHypothesisPanel";
import { ReportCopilotPanel } from "./ReportCopilotPanel";
import type { CopilotOutputData } from "./ReportCopilotPanel";
import { RuntimeHealthRegistryPanel } from "./RuntimeHealthRegistryPanel";

interface AIProviderItem {
  id: string;
  provider_key: string;
  display_name: string;
  execution_mode: "offline_local" | "local_loopback" | "external_api";
  base_url: string | null;
  default_model: string | null;
  auth_mode: "none" | "bearer_env";
  secret_env_var_name: string | null;
  secret_configured: boolean;
  is_enabled: boolean;
  is_default: boolean;
  timeout_seconds: number;
  max_input_chars: number;
  max_output_tokens: number;
  allow_confidential_tlp: boolean;
  privacy_notice: string | null;
  last_health_status: string;
  last_health_checked_at: string | null;
  last_error_summary: string | null;
}

interface CitationItem {
  label?: string;
  source_name?: string;
  record_id?: string | null;
  reference_url?: string | null;
  observed_at?: string | null;
}

interface AIRunStructuredOutput {
  mode?: string;
  extracted_iocs_defanged?: Record<string, string[]>;
  cve_ids?: string[];
  draft_attack_candidates?: Array<{
    technique_id: string;
    name: string;
    in_local_catalog: boolean;
  }>;
  input_truncated?: boolean;
  grounding_warnings?: string[];
}

interface AIPrivacyPolicyState {
  local_only_mode: boolean;
  allow_amber_external: boolean;
  env_local_only_override: boolean;
  effective_local_only: boolean;
  updated_at?: string | null;
}

interface RedactionSummary {
  total_redactions: number;
  categories?: Record<string, number>;
}

interface AIRunItem {
  id: string;
  task_type: string;
  provider_key: string;
  execution_mode: string;
  model_used: string | null;
  source_entity_type: string;
  source_entity_id: string | null;
  source_citations: CitationItem[];
  input_classification: string;
  input_sha256: string;
  input_preview: string | null;
  input_char_count: number;
  external_data_confirmed: boolean;
  status: string;
  output_text: string | null;
  structured_output: AIRunStructuredOutput;
  epistemic_label: "hypothesis" | "analyst_assessment";
  is_ai_generated: boolean;
  review_status: "draft_unreviewed" | "accepted_as_assessment" | "rejected";
  review_notes: string | null;
  duration_ms: number;
  prompt_version?: string | null;
  latency_ms?: number | null;
  token_usage_json?: Record<string, unknown> | null;
  fallback_reason?: string | null;
  redaction_summary?: RedactionSummary | null;
  evidence_grounded?: EvidenceGroundedData | null;
  cti_assessment?: CtiAssessmentData | null;
  copilot_output?: CopilotOutputData | null;
  hunting_output?: HuntingHypothesisOutputData | null;
  error_message: string | null;
  created_at: string;
}

interface DraftReportOption {
  id: string;
  report_number: string;
  title: string;
  workflow_status: string;
}

interface ConsentModalState {
  destination_host: string;
  provider_key: string;
  input_classification: string;
  message: string;
}

interface AiAssistantViewProps {
  currentUser: AuthUser;
  csrfToken: string | null;
  defaultTab?: "chat" | "settings";
}

const TASK_OPTIONS = [
  { value: "explain_context", label: "Explain Context" },
  { value: "summarize_intel", label: "Summarize Intel" },
  { value: "extract_iocs", label: "Extract IOCs" },
  { value: "draft_attack_mapping", label: "Draft ATT&CK Mapping" },
  { value: "draft_report_section", label: "Draft Report Section" },
] as const;

const ENTITY_OPTIONS = [
  "none",
  "intel_item",
  "certin_advisory",
  "ioc",
  "threat_actor",
  "malware",
  "campaign",
  "vulnerability",
  "hunt_case",
  "report",
] as const;

const TLP_OPTIONS = [
  "tlp_clear",
  "tlp_green",
  "tlp_amber",
  "tlp_amber_strict",
  "tlp_red",
  "unclassified",
] as const;

function safeHttpUrl(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) return trimmed;
  return null;
}

export function AiAssistantView({
  currentUser,
  csrfToken,
  defaultTab = "chat",
}: AiAssistantViewProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";
  const isAdmin = currentUser.role === "admin";

  const [activeTab, setActiveTab] = useState<"chat" | "settings">(defaultTab);
  const [providers, setProviders] = useState<AIProviderItem[]>([]);
  const [runs, setRuns] = useState<AIRunItem[]>([]);
  const [draftReports, setDraftReports] = useState<DraftReportOption[]>([]);
  const [privacyPolicy, setPrivacyPolicy] = useState<AIPrivacyPolicyState | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Workbench state (never persisted in localStorage)
  const [taskType, setTaskType] = useState<string>("summarize_intel");
  const [selectedProvider, setSelectedProvider] = useState<string>("offline_deterministic");
  const [sourceEntityType, setSourceEntityType] = useState<string>("none");
  const [sourceEntityId, setSourceEntityId] = useState("");
  const [inputTlp, setInputTlp] = useState<string>("tlp_amber");
  const [inputText, setInputText] = useState("");
  const [fallbackToOffline, setFallbackToOffline] = useState(true);
  const [externalConsentChecked, setExternalConsentChecked] = useState(false);

  // External consent modal
  const [consentModal, setConsentModal] = useState<ConsentModalState | null>(null);
  const [consentChecked, setConsentChecked] = useState(false);

  // Send-to-report target per run
  const [reportTargetByRun, setReportTargetByRun] = useState<Record<string, string>>({});

  // Provider edit drafts (admin-only)
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [editTimeout, setEditTimeout] = useState("25");
  const [editMaxChars, setEditMaxChars] = useState("8000");
  const [editMaxTokens, setEditMaxTokens] = useState("512");
  const [editBaseUrl, setEditBaseUrl] = useState("");
  const [editModel, setEditModel] = useState("");
  const [editEnvVar, setEditEnvVar] = useState("");

  const activeProviderCfg = providers.find((p) => p.provider_key === selectedProvider);
  const maxInputChars = activeProviderCfg?.max_input_chars ?? 8000;
  const isExternalSelected = activeProviderCfg?.execution_mode === "external_api";
  const isLocalOnlyActive = Boolean(privacyPolicy?.effective_local_only);
  const isTlpRed = inputTlp === "tlp_red";
  const processingZoneLabel = isLocalOnlyActive
    ? "Local-Only Mode"
    : isExternalSelected
      ? "External (Consent Required)"
      : "Local / Offline";

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [provRes, runsRes, rptRes, policyRes] = await Promise.all([
        fetch(`${apiBase}/ai-assistant/providers`, { credentials: "include" }),
        fetch(`${apiBase}/ai-assistant/runs?limit=25`, { credentials: "include" }),
        fetch(`${apiBase}/reports?limit=25`, { credentials: "include" }),
        fetch(`${apiBase}/ai-assistant/privacy-policy`, { credentials: "include" }),
      ]);
      if (!provRes.ok) {
        const body = (await provRes.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Failed to load AI providers (HTTP ${provRes.status}).`);
      }
      const provList = (await provRes.json()) as AIProviderItem[];
      setProviders(provList);
      if (runsRes.ok) {
        setRuns((await runsRes.json()) as AIRunItem[]);
      }
      if (rptRes.ok) {
        const body = (await rptRes.json()) as { items?: DraftReportOption[] };
        setDraftReports((body.items ?? []).filter((r) => r.workflow_status === "draft"));
      }
      if (policyRes.ok) {
        const policyData = (await policyRes.json().catch(() => null)) as Partial<AIPrivacyPolicyState> | null;
        if (policyData && typeof policyData.effective_local_only === "boolean") {
          setPrivacyPolicy({
            local_only_mode: Boolean(policyData.local_only_mode),
            allow_amber_external: Boolean(policyData.allow_amber_external),
            env_local_only_override: Boolean(policyData.env_local_only_override),
            effective_local_only: policyData.effective_local_only,
            updated_at: policyData.updated_at ?? null,
          });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI Research Assistant.");
    } finally {
      setLoading(false);
    }
  }, [apiBase]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const executeRun = async (confirmExternal: boolean) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/run`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          task_type: taskType,
          provider_key: selectedProvider,
          input_text: inputText,
          source_entity_type: sourceEntityType,
          source_entity_id: sourceEntityType !== "none" ? sourceEntityId.trim() || null : null,
          input_classification: inputTlp,
          confirm_external_data: confirmExternal,
          external_consent: confirmExternal,
          fallback_to_offline: fallbackToOffline,
        }),
      });
      if (res.status === 409 || res.status === 403) {
        const body = (await res.json().catch(() => null)) as {
          detail?: {
            code?: string;
            message?: string;
            destination_host?: string;
            provider_key?: string;
            input_classification?: string;
          };
        } | null;
        const d = body?.detail;
        if (res.status === 409 && d?.code === "EXTERNAL_AI_CONSENT_REQUIRED") {
          setConsentChecked(false);
          setConsentModal({
            destination_host: d.destination_host ?? "external host",
            provider_key: d.provider_key ?? selectedProvider,
            input_classification: d.input_classification ?? inputTlp,
            message: d.message ?? "Explicit consent required before sending data off-host.",
          });
          return;
        }
        throw new Error(d?.message ?? "Request blocked by AI privacy policy.");
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `AI run failed (HTTP ${res.status}).`);
      }
      const run = (await res.json()) as AIRunItem;
      setConsentModal(null);
      setExternalConsentChecked(false);
      setNotice(
        run.status === "fallback_offline"
          ? "Local LLM unavailable — offline deterministic engine produced a draft hypothesis."
          : `AI draft generated (${run.model_used ?? run.provider_key}). Review required.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "AI draft generation failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    const allowConsent = !isTlpRed && !isLocalOnlyActive && externalConsentChecked;
    void executeRun(allowConsent);
  };

  const handleUpdatePrivacyPolicy = async (patch: {
    local_only_mode?: boolean;
    allow_amber_external?: boolean;
  }) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/privacy-policy`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify(patch),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Policy update failed (HTTP ${res.status}).`);
      }
      const updated = (await res.json()) as AIPrivacyPolicyState;
      setPrivacyPolicy(updated);
      setExternalConsentChecked(false);
      setNotice(
        updated.effective_local_only
          ? "Local-Only Mode Active — external AI egress disabled."
          : "AI privacy policy updated."
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update AI privacy policy.");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleProvider = async (prov: AIProviderItem) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/providers/${prov.provider_key}`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ is_enabled: !prov.is_enabled }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Update failed (HTTP ${res.status}).`);
      }
      setNotice(`${prov.display_name} ${prov.is_enabled ? "disabled" : "enabled"}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update provider.");
    } finally {
      setBusy(false);
    }
  };

  const handleSaveProviderConfig = async (event: FormEvent) => {
    event.preventDefault();
    if (!editingKey) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/providers/${editingKey}`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          base_url: editBaseUrl.trim() || null,
          default_model: editModel.trim() || null,
          secret_env_var_name: editEnvVar.trim() || null,
          timeout_seconds: Number(editTimeout),
          max_input_chars: Number(editMaxChars),
          max_output_tokens: Number(editMaxTokens),
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Save failed (HTTP ${res.status}).`);
      }
      setEditingKey(null);
      setNotice(`Saved configuration for ${editingKey}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save provider config.");
    } finally {
      setBusy(false);
    }
  };

  const handleHealthCheck = async (providerKey: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/providers/${providerKey}/health`, {
        method: "POST",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Health check failed (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as { health_status: string; message: string };
      setNotice(`${providerKey}: ${data.health_status} — ${data.message}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Health check failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleReview = async (
    runId: string,
    reviewStatus: "accepted_as_assessment" | "rejected"
  ) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/runs/${runId}/review`, {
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
      setNotice(`Draft marked ${reviewStatus}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Review failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleSendToReport = async (runId: string) => {
    const targetReportId = reportTargetByRun[runId];
    if (!targetReportId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/ai-assistant/runs/${runId}/send-to-report`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ report_id: targetReportId }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Send to report failed (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as { section_heading: string };
      setNotice(`Added editable section "${data.section_heading}" to draft report.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Send to report failed.");
    } finally {
      setBusy(false);
    }
  };

  const ollamaProv = providers.find((p) => p.provider_key === "ollama_local");
  const isOllamaReady = Boolean(
    ollamaProv && ollamaProv.is_enabled && ollamaProv.last_health_status === "healthy"
  );
  const activeModelLabel = isOllamaReady
    ? `${ollamaProv?.default_model || "llama3.2:3b"} (Ready)`
    : "Ollama Offline";

  return (
    <section className="panel" aria-label="AI Research Assistant and Local AI">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              activeTab === "chat"
                ? "border-sky-500/60 bg-sky-500/15 text-sky-200"
                : "border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700 hover:text-white"
            }`}
            onClick={() => setActiveTab("chat")}
          >
            Search &amp; Chat Workbench
          </button>
          {canMutate && (
            <button
              type="button"
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                activeTab === "settings"
                  ? "border-sky-500/60 bg-sky-500/15 text-sky-200"
                  : "border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700 hover:text-white"
              }`}
              onClick={() => setActiveTab("settings")}
            >
              AI Settings &amp; Models
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            data-testid="active-local-model-pill"
            disabled={busy || !canMutate}
            onClick={() => void handleHealthCheck("ollama_local")}
            title={
              canMutate
                ? "Click to re-probe local Ollama health"
                : "Active local inference runtime status"
            }
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${
              isOllamaReady
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                : "border-slate-700 bg-slate-900/80 text-slate-300 hover:border-amber-500/50 hover:text-amber-200"
            } disabled:cursor-default`}
          >
            <span aria-hidden="true">●</span> {activeModelLabel}
          </button>
          {canMutate && !isOllamaReady && activeTab === "chat" && (
            <button
              type="button"
              onClick={() => setActiveTab("settings")}
              className="text-[11px] font-medium text-sky-400 hover:text-sky-300 hover:underline"
            >
              Configure
            </button>
          )}
        </div>
      </div>

      {activeTab === "chat" ? (
        <ChatWorkbench
          currentUser={currentUser}
          csrfToken={csrfToken}
          activeModelLabel={activeModelLabel}
        />
      ) : (
        <>
          <div className="status-card" role="note" aria-label="AI safety notice">
        <strong>AI Safety &amp; Optionality Notice:</strong> AI outputs are drafts and hypotheses —
        not verified intelligence. Core THREATNEX workflows run without AI. Analyst review is
        required before finalizing any report.
      </div>

      <div
        className="status-card"
        role="region"
        aria-label="Privacy and Data Boundary"
        style={{
          border: isLocalOnlyActive
            ? "1px solid #14b8a6"
            : isExternalSelected
              ? "1px dashed #f59e0b"
              : undefined,
        }}
      >
        <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
          <div className="action-row" style={{ flexWrap: "wrap" }}>
            <strong>Privacy &amp; Data Boundary:</strong>
            <span className="tiny-pill">{processingZoneLabel}</span>
            <span className="tiny-pill tiny-pill-muted">TLP: {inputTlp.toUpperCase()}</span>
            {isTlpRed && (
              <span className="tiny-pill" style={{ border: "1px solid #ef4444" }}>
                External Egress Locked (TLP:RED)
              </span>
            )}
            {privacyPolicy?.env_local_only_override && (
              <span className="tiny-pill tiny-pill-muted">ENV Local-Only Override</span>
            )}
          </div>
          {isAdmin && privacyPolicy && (
            <div className="action-row">
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                disabled={busy || privacyPolicy.env_local_only_override}
                onClick={() =>
                  void handleUpdatePrivacyPolicy({
                    local_only_mode: !privacyPolicy.local_only_mode,
                  })
                }
              >
                {privacyPolicy.local_only_mode ? "Disable Local-Only" : "Enable Local-Only"}
              </button>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                disabled={busy}
                onClick={() =>
                  void handleUpdatePrivacyPolicy({
                    allow_amber_external: !privacyPolicy.allow_amber_external,
                  })
                }
              >
                {privacyPolicy.allow_amber_external
                  ? "Block TLP:AMBER External"
                  : "Allow TLP:AMBER External"}
              </button>
            </div>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadAll()} />}
      {notice && (
        <div className="status-card" role="status">
          {notice}
        </div>
      )}

      {loading ? (
        <LoadingSkeleton label="Loading AI provider settings and drafts..." />
      ) : (
        <>
          <RuntimeHealthRegistryPanel currentUser={currentUser} csrfToken={csrfToken} />

          <div className="sub-card">
            <h3 className="sub-card-title">Provider &amp; Local AI Controls (M39)</h3>
            <div className="stack-list">
              {providers.map((prov) => (
                <article key={prov.provider_key} className="sub-card">
                  <div className="sub-card-header">
                    <div className="action-row">
                      <strong>{prov.display_name}</strong>
                      <span className="tiny-pill">{prov.execution_mode}</span>
                      <span className="tiny-pill tiny-pill-muted">{prov.last_health_status}</span>
                      <span className="tiny-pill tiny-pill-muted">
                        {prov.is_enabled ? "enabled" : "disabled"}
                      </span>
                      {prov.execution_mode === "external_api" && (
                        <span className="tiny-pill tiny-pill-muted">
                          {prov.secret_configured ? "secret_configured" : "secret_missing"}
                        </span>
                      )}
                    </div>
                    <div className="action-row">
                      {canMutate && (
                        <button
                          type="button"
                          className="action-btn action-btn-secondary action-btn-compact"
                          disabled={busy}
                          onClick={() => void handleHealthCheck(prov.provider_key)}
                        >
                          Check Health
                        </button>
                      )}
                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            disabled={busy}
                            onClick={() => {
                              setEditingKey(prov.provider_key);
                              setEditBaseUrl(prov.base_url ?? "");
                              setEditModel(prov.default_model ?? "");
                              setEditEnvVar(prov.secret_env_var_name ?? "");
                              setEditTimeout(String(prov.timeout_seconds));
                              setEditMaxChars(String(prov.max_input_chars));
                              setEditMaxTokens(String(prov.max_output_tokens));
                            }}
                          >
                            Configure
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-compact"
                            disabled={busy}
                            onClick={() => void handleToggleProvider(prov)}
                          >
                            {prov.is_enabled ? "Disable" : "Enable"}
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                  <p className="revision-meta">
                    Model: {prov.default_model ?? "none"} · Timeout: {prov.timeout_seconds}s · Max
                    input: {prov.max_input_chars} chars · num_predict/max_tokens:{" "}
                    {prov.max_output_tokens}
                    {prov.base_url ? ` · Endpoint: ${prov.base_url}` : ""}
                  </p>
                  {prov.privacy_notice && <p className="muted-line">{prov.privacy_notice}</p>}
                  {prov.last_error_summary && (
                    <p className="revision-meta">Last notice: {prov.last_error_summary}</p>
                  )}
                </article>
              ))}
            </div>

            {isAdmin && editingKey && (
              <form className="sub-card" onSubmit={(e) => void handleSaveProviderConfig(e)}>
                <h4 className="sub-card-title">Configure {editingKey}</h4>
                <div className="meta-grid">
                  {editingKey !== "offline_deterministic" && (
                    <label>
                      Base URL
                      <input
                        type="text"
                        value={editBaseUrl}
                        onChange={(e) => setEditBaseUrl(e.target.value)}
                        placeholder={
                          editingKey === "ollama_local"
                            ? "http://localhost:11434"
                            : editingKey === "external_openai_compatible"
                              ? "https://api.example.com"
                              : "http://127.0.0.1:8080"
                        }
                      />
                    </label>
                  )}
                  <label>
                    Default Model
                    <input
                      type="text"
                      value={editModel}
                      onChange={(e) => setEditModel(e.target.value)}
                    />
                  </label>
                  {editingKey === "external_openai_compatible" && (
                    <label>
                      Secret Env Var Name (NOT raw API key)
                      <input
                        type="text"
                        value={editEnvVar}
                        onChange={(e) => setEditEnvVar(e.target.value)}
                        placeholder="OPENAI_API_KEY"
                      />
                    </label>
                  )}
                  <label>
                    Timeout (s)
                    <input
                      type="number"
                      min="1"
                      max="120"
                      value={editTimeout}
                      onChange={(e) => setEditTimeout(e.target.value)}
                    />
                  </label>
                  <label>
                    Max Input Chars
                    <input
                      type="number"
                      min="500"
                      max="32000"
                      value={editMaxChars}
                      onChange={(e) => setEditMaxChars(e.target.value)}
                    />
                  </label>
                  <label>
                    Max Output Tokens
                    <input
                      type="number"
                      min="64"
                      max="4096"
                      value={editMaxTokens}
                      onChange={(e) => setEditMaxTokens(e.target.value)}
                    />
                  </label>
                </div>
                <div className="action-row">
                  <button type="submit" className="action-btn" disabled={busy}>
                    Save Settings
                  </button>
                  <button
                    type="button"
                    className="action-btn action-btn-secondary"
                    onClick={() => setEditingKey(null)}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>

          {canMutate && (
            <form className="sub-card" onSubmit={handleSubmit}>
              <h3 className="sub-card-title">Assistant Workbench (M38)</h3>
              <div className="meta-grid">
                <label>
                  Task
                  <select value={taskType} onChange={(e) => setTaskType(e.target.value)}>
                    {TASK_OPTIONS.map((t) => (
                      <option key={t.value} value={t.value}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Provider
                  <select
                    value={selectedProvider}
                    onChange={(e) => setSelectedProvider(e.target.value)}
                  >
                    {providers.map((p) => (
                      <option key={p.provider_key} value={p.provider_key}>
                        {p.display_name} ({p.is_enabled ? "enabled" : "disabled"})
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Grounded Entity Type
                  <select
                    value={sourceEntityType}
                    onChange={(e) => setSourceEntityType(e.target.value)}
                  >
                    {ENTITY_OPTIONS.map((eType) => (
                      <option key={eType} value={eType}>
                        {eType}
                      </option>
                    ))}
                  </select>
                </label>
                {sourceEntityType !== "none" && (
                  <label>
                    Grounded Entity UUID
                    <input
                      type="text"
                      value={sourceEntityId}
                      onChange={(e) => setSourceEntityId(e.target.value)}
                      placeholder="Entity UUID"
                    />
                  </label>
                )}
                <label>
                  TLP Classification
                  <select
                    value={inputTlp}
                    onChange={(e) => {
                      const next = e.target.value;
                      setInputTlp(next);
                      setExternalConsentChecked(false);
                    }}
                  >
                    {TLP_OPTIONS.map((tlp) => (
                      <option key={tlp} value={tlp}>
                        {tlp}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label>
                Context / Analyst Input ({inputText.length} / {maxInputChars} chars)
                <textarea
                  rows={4}
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  placeholder="Paste threat advisory text, indicators, or context to analyze..."
                />
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={fallbackToOffline}
                  onChange={(e) => setFallbackToOffline(e.target.checked)}
                />{" "}
                Fallback to offline deterministic mode if local LLM unavailable
              </label>
              <label>
                <input
                  type="checkbox"
                  aria-label="Explicit per-request external AI consent"
                  checked={externalConsentChecked && !isTlpRed && !isLocalOnlyActive}
                  disabled={isTlpRed || isLocalOnlyActive || !isExternalSelected}
                  onChange={(e) => setExternalConsentChecked(e.target.checked)}
                />{" "}
                {isTlpRed
                  ? "External AI consent locked — TLP:RED cannot leave this host."
                  : isLocalOnlyActive
                    ? "External AI consent locked — Local-Only Mode Active."
                    : "Explicit per-request consent to send redacted context to external AI"}
              </label>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={busy}>
                  Generate Draft
                </button>
              </div>
            </form>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Draft Review Queue &amp; Run History ({runs.length})</h3>
            {runs.length === 0 ? (
              <EmptyState
                title="No AI drafts yet"
                description="Use the workbench above to generate a draft summary, IOC extraction, or ATT&CK mapping."
              />
            ) : (
              <div className="stack-list">
                {runs.map((run) => {
                  const iocs = run.structured_output?.extracted_iocs_defanged ?? {};
                  const flatIocs = Object.values(iocs).flat();
                  const attackCands = run.structured_output?.draft_attack_candidates ?? [];
                  const isHypothesis = run.epistemic_label === "hypothesis";
                  return (
                    <article key={run.id} className="sub-card">
                      <div className="sub-card-header">
                        <div className="action-row">
                          <span className="tiny-pill">{run.task_type}</span>
                          <span
                            className="tiny-pill"
                            style={{
                              border: isHypothesis ? "1px dashed #f59e0b" : "1px solid #14b8a6",
                            }}
                          >
                            {isHypothesis ? "AI-Generated Hypothesis" : "Analyst Assessment"}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">{run.status}</span>
                          <span className="tiny-pill tiny-pill-muted">{run.review_status}</span>
                          {run.prompt_version && (
                            <span className="tiny-pill tiny-pill-muted">{run.prompt_version}</span>
                          )}
                          {run.fallback_reason && (
                            <span
                              className="tiny-pill tiny-pill-muted"
                              title={run.fallback_reason}
                              style={{ border: "1px dashed #f59e0b" }}
                            >
                              fallback
                            </span>
                          )}
                          {(run.redaction_summary?.total_redactions ?? 0) > 0 && (
                            <span className="tiny-pill tiny-pill-muted">
                              Redacted: {run.redaction_summary?.total_redactions}
                            </span>
                          )}
                        </div>
                        <span className="revision-meta">
                          {run.model_used ?? run.provider_key} · {run.execution_mode} ·{" "}
                          {run.latency_ms ?? run.duration_ms} ms
                        </span>
                      </div>

                      {run.output_text && (
                        <pre
                          style={{
                            whiteSpace: "pre-wrap",
                            fontFamily: "inherit",
                            margin: "0.5rem 0",
                          }}
                        >
                          {run.output_text}
                        </pre>
                      )}
                      {run.error_message && (
                        <p className="revision-meta">Notice: {run.error_message}</p>
                      )}

                      {flatIocs.length > 0 && (
                        <p className="revision-meta">
                          Extracted IOCs (defanged):{" "}
                          {flatIocs.map((val, idx) => (
                            <code key={`${run.id}-ioc-${idx}`} style={{ marginRight: "0.4rem" }}>
                              {val}
                            </code>
                          ))}
                        </p>
                      )}

                      {attackCands.length > 0 && (
                        <div className="action-row">
                          {attackCands.map((cand) => (
                            <span key={`${run.id}-${cand.technique_id}`} className="tiny-pill">
                              {cand.technique_id}: {cand.name}
                            </span>
                          ))}
                        </div>
                      )}

                      {run.evidence_grounded && (
                        <EvidenceGroundedPanel
                          data={run.evidence_grounded}
                          citations={run.source_citations}
                        />
                      )}

                      {run.cti_assessment && <CtiAssessmentPanel data={run.cti_assessment} />}

                      {run.copilot_output && (
                        <ReportCopilotPanel
                          runId={run.id}
                          data={run.copilot_output}
                          reports={draftReports}
                          canMutate={canMutate}
                          csrfToken={csrfToken}
                        />
                      )}

                      {run.hunting_output && (
                        <HuntingHypothesisPanel
                          runId={run.id}
                          data={run.hunting_output}
                          canMutate={canMutate}
                          csrfToken={csrfToken}
                        />
                      )}

                      {run.source_citations.length > 0 && (
                        <ul className="revision-list">
                          {run.source_citations.map((c, idx) => {
                            const href = safeHttpUrl(c.reference_url);
                            return (
                              <li key={`${run.id}-cite-${idx}`} className="revision-meta">
                                [S{idx + 1}] {c.label ?? c.source_name}
                                {href && (
                                  <>
                                    {" "}
                                    <a href={href} target="_blank" rel="noopener noreferrer">
                                      Source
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
                            disabled={busy}
                            onClick={() => void handleReview(run.id, "accepted_as_assessment")}
                          >
                            Accept as Assessment
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary action-btn-compact"
                            disabled={busy}
                            onClick={() => void handleReview(run.id, "rejected")}
                          >
                            Reject
                          </button>
                          {draftReports.length > 0 && run.output_text && (
                            <>
                              <select
                                aria-label="Target draft report"
                                value={reportTargetByRun[run.id] ?? ""}
                                onChange={(e) =>
                                  setReportTargetByRun((prev) => ({
                                    ...prev,
                                    [run.id]: e.target.value,
                                  }))
                                }
                              >
                                <option value="">Select draft report...</option>
                                {draftReports.map((r) => (
                                  <option key={r.id} value={r.id}>
                                    {r.report_number} — {r.title}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                className="action-btn action-btn-secondary action-btn-compact"
                                disabled={busy || !reportTargetByRun[run.id]}
                                onClick={() => void handleSendToReport(run.id)}
                              >
                                Send Draft Section to Report
                              </button>
                            </>
                          )}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}

      {consentModal && (
        <div className="cmd-backdrop" role="presentation">
          <div
            className="cmd-dialog"
            role="dialog"
            aria-modal="true"
            aria-label="External AI Privacy Consent"
          >
            <h3 className="sub-card-title">External AI Data-Egress Consent</h3>
            <p className="muted-line">{consentModal.message}</p>
            <p className="revision-meta">
              Provider: {consentModal.provider_key} · Destination: {consentModal.destination_host}{" "}
              · TLP: {consentModal.input_classification}
            </p>
            <label>
              <input
                type="checkbox"
                checked={consentChecked}
                onChange={(e) => setConsentChecked(e.target.checked)}
              />{" "}
              I understand this text will leave the local machine to {consentModal.destination_host}.
            </label>
            <div className="action-row">
              <button
                type="button"
                className="action-btn"
                disabled={busy || !consentChecked}
                onClick={() => void executeRun(true)}
              >
                Confirm &amp; Send External Draft Request
              </button>
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => setConsentModal(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
        </>
      )}
    </section>
  );
}
