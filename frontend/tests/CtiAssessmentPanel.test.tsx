import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { CtiAssessmentPanel } from "../src/features/ai-assistant/CtiAssessmentPanel";
import type { CtiAssessmentData } from "../src/features/ai-assistant/CtiAssessmentPanel";

const SAMPLE: CtiAssessmentData = {
  banner: "AI Draft — Needs Analyst Review",
  key_judgement: "Based on 1 grounded source(s), classified as P1_INDIA (reported_targeting).",
  confidence: {
    level: "medium",
    rationale: "Single-source advisory; corroboration recommended.",
    gap_note: "1 intelligence gap(s) remain open.",
  },
  facts: [{ statement: "Advisory CIVN-2026-0102 referenced." }],
  assessments: [{ statement: "Relevant to BFSI sector triage." }],
  hypotheses: [{ statement: "Potential credential phishing." }],
  alternative_explanations: ["Opportunistic scanning."],
  intelligence_gaps: ["Victimology not established."],
  india_relevance: {
    geo_tier: "P1_INDIA",
    relevance_status: "reported_targeting",
    primary_affected_country: "India",
    other_affected_countries: ["Bangladesh"],
    affected_sectors: ["BFSI"],
    cert_in_or_advisory_refs: ["CIVN-2026-0102"],
    assessment_summary: "Reported India relevance; corroboration recommended.",
    attribution_caveat: "IP geolocation does NOT establish threat actor nationality.",
  },
};

describe("v1.2.4 CtiAssessmentPanel", () => {
  afterEach(() => cleanup());

  it("renders Key Judgement, Confidence rationale, India relevance, caveat, and tabs", () => {
    render(<CtiAssessmentPanel data={SAMPLE} />);

    expect(screen.getByText(/AI Draft — Needs Analyst Review/i)).toBeTruthy();
    expect(screen.getByText(/Key Judgement:/i)).toBeTruthy();
    expect(screen.getByText(/Confidence: MEDIUM/i)).toBeTruthy();
    expect(screen.getByText("P1_INDIA")).toBeTruthy();
    expect(screen.getByText("reported_targeting")).toBeTruthy();
    expect(screen.getByText(/Sectors: BFSI/i)).toBeTruthy();
    expect(screen.getByText(/IP geolocation does NOT establish/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Gaps/i }));
    expect(screen.getByText("Victimology not established.")).toBeTruthy();
  });
});
