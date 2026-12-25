import { useState } from "react";
import { getFrontendEnv } from "../../lib/env";

export interface CopilotMitreSuggestion {
  technique_id: string;
  name: string;
  review_label: string;
  source_refs?: string[];
}

export interface CopilotOutputData {
  banner?: string;
  mode?: string;
  mitre_suggestions?: CopilotMitreSuggestion[];
  report_sections?: Array<{
    key: string;
    heading: string;
    epistemic_label: string;
    body: string;
  }>;
}

interface ReportOption {
  id: string;
  report_number: string;
  title: string;
  workflow_status: string;
}

interface ReportCopilotPanelProps {
  runId: string;
  data: CopilotOutputData;
  reports?: ReportOption[];
  canMutate: boolean;
  csrfToken: string | null;
}

const MODE_LABELS: Array<{ value: string; label: string }> = [
  { value: "plain_english_briefing", label: "Plain-English Briefing" },
  { value: "technical_assessment", label: "Technical Assessment" },
  { value: "actor_malware_summary", label: "Actor/Malware Summary" },
  { value: "campaign_analysis", label: "Campaign Analysis" },
  { value: "mitre_attack_suggestions", label: "MITRE ATT&CK Drafts" },
];

export function ReportCopilotPanel({
  runId,
  data,
  reports = [],
  canMutate,
  csrfToken,
}: ReportCopilotPanelProps) {
  const apiBase = getFrontendEnv().apiBaseUrl;
  const [mode, setMode] = useState(data.mode ?? "plain_english_briefing");
  const [targetId, setTargetId] = useState<string>("");
  const [forkApproved, setForkApproved] = useState(false);
  const [acceptedTechniques, setAcceptedTechniques] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectedReport = reports.find((r) => r.id === targetId);
  const isImmutableTarget =
    selectedReport?.workflow_status === "approved" ||
    selectedReport?.workflow_status === "superseded";
  const mitreList = data.mitre_suggestions ?? [];
  const sectionCount = data.report_sections?.length ?? 0;

  const handleApplyToReport = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/runs/${runId}/apply-to-report`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          report_id: targetId || null,
          fork_new_version: Boolean(isImmutableTarget && forkApproved),
          mode,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Apply to report failed (HTTP ${res.status}).`);
      }
      const result = (await res.json()) as {
        report_number: string;
        version_number: number;
        forked: boolean;
      };
      setNotice(
        result.forked
          ? `Forked ${result.report_number} v${result.version_number} with ${sectionCount} copilot draft section(s).`
          : `Applied ${sectionCount} copilot draft section(s) to ${result.report_number} v${result.version_number}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to apply copilot draft.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="status-card"
      aria-label="Report Copilot"
      style={{ marginTop: "0.5rem", border: "1px solid rgba(56, 189, 248, 0.28)" }}
    >
      <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <strong>Report Copilot · {data.banner ?? "AI Draft — Needs Analyst Review"}</strong>
        <span className="tiny-pill tiny-pill-muted">{sectionCount} draft section(s)</span>
      </div>

      {mitreList.length > 0 && (
        <div style={{ marginTop: "0.45rem" }}>
          <div className="muted-line">Candidate MITRE ATT&amp;CK Mappings (Analyst Review):</div>
          <div
            className="action-row"
            style={{ flexWrap: "wrap", gap: "0.35rem", marginTop: "0.25rem" }}
          >
            {mitreList.map((m) => {
              const accepted = Boolean(acceptedTechniques[m.technique_id]);
              return (
                <button
                  key={m.technique_id}
                  type="button"
                  disabled={!canMutate}
                  className={accepted ? "tiny-pill" : "tiny-pill tiny-pill-muted"}
                  style={{ border: accepted ? "1px solid #14b8a6" : "1px dashed #f59e0b" }}
                  onClick={() =>
                    setAcceptedTechniques((prev) => ({
                      ...prev,
                      [m.technique_id]: !prev[m.technique_id],
                    }))
                  }
                >
                  {m.technique_id}: {m.name} ({accepted ? "Selected" : "AI Draft"})
                </button>
              );
            })}
          </div>
        </div>
      )}

      {canMutate ? (
        <div
          className="action-row"
          style={{ flexWrap: "wrap", gap: "0.45rem", marginTop: "0.5rem" }}
        >
          <select
            aria-label="Copilot mode"
            value={mode}
            onChange={(e) => setMode(e.target.value)}
          >
            {MODE_LABELS.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
          <select
            aria-label="Copilot target report"
            value={targetId}
            onChange={(e) => {
              setTargetId(e.target.value);
              setForkApproved(false);
            }}
          >
            <option value="">New Draft Report</option>
            {reports.map((r) => (
              <option key={r.id} value={r.id}>
                {r.report_number} ({r.workflow_status}) — {r.title}
              </option>
            ))}
          </select>
          {isImmutableTarget && (
            <label className="revision-meta">
              <input
                type="checkbox"
                checked={forkApproved}
                onChange={(e) => setForkApproved(e.target.checked)}
              />{" "}
              Fork approved version (immutability guard)
            </label>
          )}
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            disabled={busy}
            onClick={() => void handleApplyToReport()}
          >
            Send Draft to Report Studio
          </button>
        </div>
      ) : (
        <p className="muted-line" style={{ marginTop: "0.4rem" }}>
          Read-only viewer role: cannot send AI drafts to Report Studio.
        </p>
      )}

      {isImmutableTarget && !forkApproved && (
        <p className="revision-meta" role="alert" style={{ marginTop: "0.3rem" }}>
          Approved reports are immutable — sending without Fork checked will return HTTP 409.
        </p>
      )}
      {error && (
        <p className="revision-meta" role="alert" style={{ marginTop: "0.3rem" }}>
          {error}
        </p>
      )}
      {notice && (
        <p className="revision-meta" role="status" style={{ marginTop: "0.3rem" }}>
          {notice}
        </p>
      )}
    </div>
  );
}
