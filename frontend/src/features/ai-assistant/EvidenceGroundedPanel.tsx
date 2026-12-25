import { useState } from "react";

export interface EvidenceGroundedData {
  banner?: string;
  verified_facts?: Array<{
    statement: string;
    source_refs?: string[];
    observed_at?: string | null;
  }>;
  source_reported_claims?: Array<{
    statement: string;
    source_refs?: string[];
    caveat?: string;
    observed_at?: string | null;
  }>;
  assessments?: Array<{ statement: string; based_on?: string[] }>;
  hypotheses?: Array<{ statement: string; validation_needed?: string }>;
  alternative_explanations?: string[];
  confidence?: { level: "high" | "medium" | "low"; rationale: string };
  unsupported_claims?: Array<{ statement: string; reason: string }>;
  intelligence_gaps?: string[];
  not_established?: boolean;
}

interface CitationRef {
  label?: string;
  source_name?: string;
  observed_at?: string | null;
}

interface EvidenceGroundedPanelProps {
  data: EvidenceGroundedData;
  citations?: CitationRef[];
}

type TabKey =
  | "facts"
  | "claims"
  | "assessments"
  | "hypotheses"
  | "alternatives"
  | "unsupported"
  | "gaps";

export function EvidenceGroundedPanel({ data, citations = [] }: EvidenceGroundedPanelProps) {
  const facts = data.verified_facts ?? [];
  const claims = data.source_reported_claims ?? [];
  const assessments = data.assessments ?? [];
  const hypotheses = data.hypotheses ?? [];
  const alternatives = data.alternative_explanations ?? [];
  const unsupported = data.unsupported_claims ?? [];
  const gaps = data.intelligence_gaps ?? [];
  const conf = data.confidence;

  const [tab, setTab] = useState<TabKey>(unsupported.length > 0 ? "unsupported" : "facts");

  const tabs: Array<{ key: TabKey; label: string; count: number; warn?: boolean }> = [
    { key: "facts", label: "Verified Facts", count: facts.length },
    { key: "claims", label: "Source Claims", count: claims.length },
    { key: "assessments", label: "Assessments", count: assessments.length },
    { key: "hypotheses", label: "Hypotheses", count: hypotheses.length },
    { key: "alternatives", label: "Alternative Explanations", count: alternatives.length },
    {
      key: "unsupported",
      label: "Unsupported Claims",
      count: unsupported.length,
      warn: unsupported.length > 0,
    },
    { key: "gaps", label: "Intelligence Gaps", count: gaps.length },
  ];

  const confBorder =
    conf?.level === "high" ? "#14b8a6" : conf?.level === "medium" ? "#f59e0b" : "#ef4444";

  return (
    <div
      className="status-card"
      aria-label="Evidence-Grounded Output"
      style={{ marginTop: "0.5rem", border: "1px solid rgba(148, 163, 184, 0.25)" }}
    >
      <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <strong>{data.banner ?? "AI Draft — Needs Analyst Review"}</strong>
        {conf && (
          <span className="tiny-pill" style={{ border: `1px solid ${confBorder}` }}>
            Confidence: {conf.level.toUpperCase()} — {conf.rationale}
          </span>
        )}
      </div>

      <div
        className="action-row"
        role="tablist"
        aria-label="Evidence breakdown sections"
        style={{ flexWrap: "wrap", gap: "0.35rem", marginTop: "0.45rem" }}
      >
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            role="tab"
            aria-selected={tab === t.key}
            className={
              tab === t.key
                ? "action-btn action-btn-compact"
                : "action-btn action-btn-secondary action-btn-compact"
            }
            style={t.warn ? { border: "1px dashed #ef4444" } : undefined}
            onClick={() => setTab(t.key)}
          >
            {t.label} ({t.count})
          </button>
        ))}
      </div>

      <div style={{ marginTop: "0.5rem" }}>
        {tab === "facts" &&
          (facts.length === 0 ? (
            <p className="muted-line">Not Established / Not Available</p>
          ) : (
            <ul className="revision-list">
              {facts.map((f, i) => (
                <li key={`fact-${i}`} className="revision-meta">
                  {f.statement}{" "}
                  {f.source_refs && f.source_refs.length > 0 && (
                    <span className="tiny-pill tiny-pill-muted">[{f.source_refs.join(", ")}]</span>
                  )}
                  {f.observed_at && <span> · {f.observed_at}</span>}
                </li>
              ))}
            </ul>
          ))}

        {tab === "claims" &&
          (claims.length === 0 ? (
            <p className="muted-line">No external source-reported claims attached.</p>
          ) : (
            <ul className="revision-list">
              {claims.map((c, i) => (
                <li key={`claim-${i}`} className="revision-meta">
                  {c.statement}{" "}
                  {c.source_refs && c.source_refs.length > 0 && (
                    <span className="tiny-pill tiny-pill-muted">[{c.source_refs.join(", ")}]</span>
                  )}
                  {c.caveat && <span className="muted-line"> — {c.caveat}</span>}
                </li>
              ))}
            </ul>
          ))}

        {tab === "assessments" &&
          (assessments.length === 0 ? (
            <p className="muted-line">Not Established / Not Available</p>
          ) : (
            <ul className="revision-list">
              {assessments.map((a, i) => (
                <li key={`assess-${i}`} className="revision-meta">
                  {a.statement}{" "}
                  {a.based_on && a.based_on.length > 0 && (
                    <span className="tiny-pill tiny-pill-muted">
                      basis: {a.based_on.join(", ")}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          ))}

        {tab === "hypotheses" &&
          (hypotheses.length === 0 ? (
            <p className="muted-line">No testable hypotheses generated.</p>
          ) : (
            <ul className="revision-list">
              {hypotheses.map((h, i) => (
                <li key={`hyp-${i}`} className="revision-meta">
                  {h.statement}
                  {h.validation_needed && (
                    <span className="muted-line"> · Validate: {h.validation_needed}</span>
                  )}
                </li>
              ))}
            </ul>
          ))}

        {tab === "alternatives" &&
          (alternatives.length === 0 ? (
            <p className="muted-line">None listed.</p>
          ) : (
            <ul className="revision-list">
              {alternatives.map((alt, i) => (
                <li key={`alt-${i}`} className="revision-meta">
                  {alt}
                </li>
              ))}
            </ul>
          ))}

        {tab === "unsupported" &&
          (unsupported.length === 0 ? (
            <p className="muted-line">No unsupported claims detected in this draft.</p>
          ) : (
            <ul className="revision-list">
              {unsupported.map((u, i) => (
                <li key={`unsup-${i}`} className="revision-meta">
                  <span
                    className="tiny-pill"
                    style={{ border: "1px dashed #ef4444", marginRight: "0.35rem" }}
                  >
                    Unsupported
                  </span>
                  <strong>{u.statement}:</strong> {u.reason}
                </li>
              ))}
            </ul>
          ))}

        {tab === "gaps" &&
          (gaps.length === 0 ? (
            <p className="muted-line">No major intelligence gaps flagged.</p>
          ) : (
            <ul className="revision-list">
              {gaps.map((g, i) => (
                <li key={`gap-${i}`} className="revision-meta">
                  {g}
                </li>
              ))}
            </ul>
          ))}
      </div>

      {citations.length > 0 && (
        <div
          className="action-row"
          style={{ flexWrap: "wrap", gap: "0.35rem", marginTop: "0.45rem" }}
        >
          {citations.map((c, idx) => (
            <span key={`src-chip-${idx}`} className="tiny-pill tiny-pill-muted">
              [S{idx + 1}] {c.label ?? c.source_name ?? "Record"}
              {c.observed_at ? ` · ${c.observed_at}` : ""}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
