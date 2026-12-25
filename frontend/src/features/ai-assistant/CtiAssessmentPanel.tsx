import { useState } from "react";

export interface IndiaRelevanceData {
  geo_tier: "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL";
  relevance_status:
    | "confirmed_targeting"
    | "reported_targeting"
    | "observed_regional_activity"
    | "potential_spillover"
    | "general_global_relevance"
    | "unknown_insufficient_evidence";
  primary_affected_country: string;
  other_affected_countries?: string[];
  affected_sectors?: string[];
  cert_in_or_advisory_refs?: string[];
  assessment_summary: string;
  attribution_caveat: string;
}

export interface CtiAssessmentData {
  banner?: string;
  key_judgement: string;
  supporting_evidence_refs?: Array<{
    ref: string;
    label: string;
    source_name: string;
    observed_at?: string | null;
  }>;
  confidence?: {
    level: "high" | "medium" | "low";
    rationale: string;
    gap_note?: string;
  };
  facts?: Array<{ statement: string; source_refs?: string[] }>;
  assessments?: Array<{ statement: string; based_on?: string[] }>;
  hypotheses?: Array<{ statement: string; validation_needed?: string }>;
  alternative_explanations?: string[];
  intelligence_gaps?: string[];
  india_relevance?: IndiaRelevanceData;
}

interface CtiAssessmentPanelProps {
  data: CtiAssessmentData;
}

type AssessmentTab = "facts" | "assessments" | "hypotheses" | "alternatives" | "gaps";

export function CtiAssessmentPanel({ data }: CtiAssessmentPanelProps) {
  const [tab, setTab] = useState<AssessmentTab>("facts");
  const conf = data.confidence;
  const india = data.india_relevance;
  const facts = data.facts ?? [];
  const assessments = data.assessments ?? [];
  const hypotheses = data.hypotheses ?? [];
  const alternatives = data.alternative_explanations ?? [];
  const gaps = data.intelligence_gaps ?? [];

  const confBorder =
    conf?.level === "high" ? "#14b8a6" : conf?.level === "medium" ? "#f59e0b" : "#ef4444";
  const tierBorder =
    india?.geo_tier === "P1_INDIA"
      ? "#14b8a6"
      : india?.geo_tier === "P2_NEIGHBOURS"
        ? "#f59e0b"
        : "#64748b";

  return (
    <div
      className="status-card"
      aria-label="CTI Structured Assessment"
      style={{ marginTop: "0.5rem", border: "1px solid rgba(20, 184, 166, 0.3)" }}
    >
      <div className="action-row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <strong>CTI Assessment · {data.banner ?? "AI Draft — Needs Analyst Review"}</strong>
        {conf && (
          <span className="tiny-pill" style={{ border: `1px solid ${confBorder}` }}>
            Confidence: {conf.level.toUpperCase()} — {conf.rationale}
            {conf.gap_note ? ` (${conf.gap_note})` : ""}
          </span>
        )}
      </div>

      <div style={{ marginTop: "0.45rem" }}>
        <div className="revision-meta">
          <strong>Key Judgement:</strong> {data.key_judgement}
        </div>
      </div>

      {india && (
        <div
          className="sub-card"
          aria-label="India-Priority Relevance"
          style={{ marginTop: "0.5rem", padding: "0.55rem 0.75rem" }}
        >
          <div className="action-row" style={{ flexWrap: "wrap", gap: "0.35rem" }}>
            <span className="tiny-pill" style={{ border: `1px solid ${tierBorder}` }}>
              {india.geo_tier}
            </span>
            <span className="tiny-pill tiny-pill-muted">{india.relevance_status}</span>
            <span className="tiny-pill tiny-pill-muted">
              Primary: {india.primary_affected_country}
            </span>
          </div>
          <p className="revision-meta" style={{ marginTop: "0.3rem" }}>
            {india.assessment_summary}
          </p>
          {(india.other_affected_countries?.length ?? 0) > 0 && (
            <p className="revision-meta">
              Regional countries: {india.other_affected_countries?.join(", ")}
            </p>
          )}
          {(india.affected_sectors?.length ?? 0) > 0 && (
            <p className="revision-meta">Sectors: {india.affected_sectors?.join(", ")}</p>
          )}
          {(india.cert_in_or_advisory_refs?.length ?? 0) > 0 && (
            <p className="revision-meta">
              Advisories/CVEs: {india.cert_in_or_advisory_refs?.join(", ")}
            </p>
          )}
          <p className="muted-line" style={{ marginTop: "0.25rem" }}>
            {india.attribution_caveat}
          </p>
        </div>
      )}

      <div
        className="action-row"
        role="tablist"
        aria-label="CTI Assessment breakdown"
        style={{ flexWrap: "wrap", gap: "0.35rem", marginTop: "0.45rem" }}
      >
        {(
          [
            ["facts", `Facts (${facts.length})`],
            ["assessments", `Assessments (${assessments.length})`],
            ["hypotheses", `Hypotheses (${hypotheses.length})`],
            ["alternatives", `Alternatives (${alternatives.length})`],
            ["gaps", `Gaps (${gaps.length})`],
          ] as Array<[AssessmentTab, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            className={
              tab === key
                ? "action-btn action-btn-compact"
                : "action-btn action-btn-secondary action-btn-compact"
            }
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      <div style={{ marginTop: "0.4rem" }}>
        {tab === "facts" &&
          (facts.length === 0 ? (
            <p className="muted-line">Not Established / Insufficient Evidence</p>
          ) : (
            <ul className="revision-list">
              {facts.map((f, idx) => (
                <li key={`af-${idx}`} className="revision-meta">
                  {f.statement}
                </li>
              ))}
            </ul>
          ))}
        {tab === "assessments" &&
          (assessments.length === 0 ? (
            <p className="muted-line">No assessments available.</p>
          ) : (
            <ul className="revision-list">
              {assessments.map((a, idx) => (
                <li key={`aa-${idx}`} className="revision-meta">
                  {a.statement}
                </li>
              ))}
            </ul>
          ))}
        {tab === "hypotheses" &&
          (hypotheses.length === 0 ? (
            <p className="muted-line">No hypotheses available.</p>
          ) : (
            <ul className="revision-list">
              {hypotheses.map((h, idx) => (
                <li key={`ah-${idx}`} className="revision-meta">
                  {h.statement}
                </li>
              ))}
            </ul>
          ))}
        {tab === "alternatives" &&
          (alternatives.length === 0 ? (
            <p className="muted-line">No alternative explanations listed.</p>
          ) : (
            <ul className="revision-list">
              {alternatives.map((alt, idx) => (
                <li key={`alt-${idx}`} className="revision-meta">
                  {alt}
                </li>
              ))}
            </ul>
          ))}
        {tab === "gaps" &&
          (gaps.length === 0 ? (
            <p className="muted-line">No major intelligence gaps flagged.</p>
          ) : (
            <ul className="revision-list">
              {gaps.map((g, idx) => (
                <li key={`ag-${idx}`} className="revision-meta">
                  {g}
                </li>
              ))}
            </ul>
          ))}
      </div>
    </div>
  );
}
