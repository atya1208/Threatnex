import { useState } from "react";
import { getFrontendEnv } from "../../lib/env";

export interface HuntingHypothesisItem {
  id: string;
  title: string;
  statement: string;
  observed_behaviours?: Array<{ description: string; source_refs?: string[] }>;
  mitre_techniques?: Array<{ technique_id: string; name: string; review_label?: string }>;
  required_telemetry?: string[];
  pivots?: string[];
  false_positive_notes?: string[];
  validation_steps?: string[];
  confidence?: { level: "high" | "medium" | "low"; rationale: string };
}

export interface DetectionDraftItem {
  rule_type: "sigma" | "yara" | "snort" | "siem_query" | "edr_query";
  title: string;
  status: string;
  rationale?: string;
  source_refs?: string[];
  rule_body: string;
}

export interface HuntingHypothesisOutputData {
  banner?: string;
  validation_warning?: string;
  hypotheses?: HuntingHypothesisItem[];
  detection_drafts?: DetectionDraftItem[];
  intelligence_gaps?: string[];
}

interface HuntingHypothesisPanelProps {
  runId: string;
  data: HuntingHypothesisOutputData;
  canMutate: boolean;
  csrfToken: string | null;
}

const RULE_LABELS: Record<string, string> = {
  sigma: "Sigma",
  yara: "YARA",
  snort: "Snort",
  siem_query: "SIEM",
  edr_query: "EDR",
};

export function HuntingHypothesisPanel({
  runId,
  data,
  canMutate,
  csrfToken,
}: HuntingHypothesisPanelProps) {
  const apiBase = getFrontendEnv().apiBaseUrl;
  const hypotheses = data.hypotheses ?? [];
  const drafts = data.detection_drafts ?? [];
  const gaps = data.intelligence_gaps ?? [];
  const [selectedRule, setSelectedRule] = useState<string>(drafts[0]?.rule_type ?? "sigma");
  const [huntCaseId, setHuntCaseId] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const activeDraft = drafts.find((d) => d.rule_type === selectedRule) ?? drafts[0];

  const handleLinkToHunt = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/runs/${runId}/link-to-hunt`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          hunt_case_id: huntCaseId.trim() || null,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Link to hunt failed (HTTP ${res.status}).`);
      }
      const result = (await res.json()) as {
        case_code: string;
        created: boolean;
        hypothesis_count: number;
      };
      setNotice(
        result.created
          ? `Created hunt case ${result.case_code} with ${result.hypothesis_count} hypothesis draft(s).`
          : `Linked ${result.hypothesis_count} hypothesis draft(s) to ${result.case_code}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to link to Hunting Room.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="status-card"
      aria-label="Hunting Hypothesis Builder"
      style={{ marginTop: "0.5rem", border: "1px solid rgba(245, 158, 11, 0.35)" }}
    >
      <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <strong>{data.banner ?? "AI Draft — Needs Analyst Review"}</strong>
        <span className="tiny-pill" style={{ border: "1px dashed #f59e0b" }}>
          {data.validation_warning ?? "Untested — Validate in Lab/SIEM Before Production"}
        </span>
      </div>

      <div className="stack-list" style={{ marginTop: "0.45rem" }}>
        {hypotheses.map((h) => (
          <article key={h.id} className="sub-card" style={{ padding: "0.55rem 0.75rem" }}>
            <div className="action-row" style={{ flexWrap: "wrap", gap: "0.35rem" }}>
              <strong>
                [{h.id}] {h.title}
              </strong>
              {h.confidence && (
                <span className="tiny-pill tiny-pill-muted">
                  Confidence: {h.confidence.level.toUpperCase()}
                </span>
              )}
              {(h.mitre_techniques ?? []).map((m) => (
                <span key={`${h.id}-${m.technique_id}`} className="tiny-pill tiny-pill-muted">
                  {m.technique_id} (AI Draft)
                </span>
              ))}
            </div>
            <p className="revision-meta" style={{ marginTop: "0.25rem" }}>
              {h.statement}
            </p>
            {(h.required_telemetry?.length ?? 0) > 0 && (
              <p className="muted-line" style={{ marginTop: "0.25rem" }}>
                <strong>Telemetry Checklist:</strong> {h.required_telemetry?.join(" · ")}
              </p>
            )}
            {(h.false_positive_notes?.length ?? 0) > 0 && (
              <p className="muted-line">
                <strong>False Positives:</strong> {h.false_positive_notes?.join(" · ")}
              </p>
            )}
            {(h.validation_steps?.length ?? 0) > 0 && (
              <p className="muted-line">
                <strong>Validation:</strong> {h.validation_steps?.join(" · ")}
              </p>
            )}
          </article>
        ))}
      </div>

      {drafts.length > 0 && (
        <div style={{ marginTop: "0.55rem" }}>
          <div
            className="action-row"
            role="tablist"
            aria-label="Starter detection draft tabs"
            style={{ flexWrap: "wrap", gap: "0.35rem" }}
          >
            {drafts.map((d) => (
              <button
                key={d.rule_type}
                type="button"
                role="tab"
                aria-selected={selectedRule === d.rule_type}
                className={
                  selectedRule === d.rule_type
                    ? "action-btn action-btn-compact"
                    : "action-btn action-btn-secondary action-btn-compact"
                }
                onClick={() => setSelectedRule(d.rule_type)}
              >
                {RULE_LABELS[d.rule_type] ?? d.rule_type}
              </button>
            ))}
          </div>
          {activeDraft && (
            <div style={{ marginTop: "0.35rem" }}>
              <div className="revision-meta">
                <strong>{activeDraft.title}</strong> ·{" "}
                <span className="tiny-pill tiny-pill-muted">{activeDraft.status}</span>
              </div>
              <pre
                style={{
                  whiteSpace: "pre-wrap",
                  padding: "0.55rem",
                  marginTop: "0.25rem",
                  borderRadius: "6px",
                  background: "rgba(15, 23, 42, 0.65)",
                  fontSize: "0.78rem",
                }}
              >
                <code>{activeDraft.rule_body}</code>
              </pre>
            </div>
          )}
        </div>
      )}

      {gaps.length > 0 && (
        <p className="muted-line" style={{ marginTop: "0.35rem" }}>
          <strong>Telemetry Gaps:</strong> {gaps.join(" · ")}
        </p>
      )}

      {canMutate ? (
        <div
          className="action-row"
          style={{ flexWrap: "wrap", gap: "0.45rem", marginTop: "0.5rem" }}
        >
          <input
            type="text"
            className="filter-input"
            aria-label="Optional existing hunt case UUID"
            placeholder="Existing hunt_case UUID (blank = new draft)"
            value={huntCaseId}
            onChange={(e) => setHuntCaseId(e.target.value)}
          />
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            disabled={busy}
            onClick={() => void handleLinkToHunt()}
          >
            Link to Hunting Room
          </button>
        </div>
      ) : (
        <p className="muted-line" style={{ marginTop: "0.4rem" }}>
          Read-only viewer role: cannot link drafts to Hunting Room.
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
