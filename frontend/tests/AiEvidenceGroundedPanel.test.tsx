import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { EvidenceGroundedPanel } from "../src/features/ai-assistant/EvidenceGroundedPanel";
import type { EvidenceGroundedData } from "../src/features/ai-assistant/EvidenceGroundedPanel";

const SAMPLE: EvidenceGroundedData = {
  banner: "AI Draft — Needs Analyst Review",
  verified_facts: [
    {
      statement: "Extracted indicator (defanged): ipv4: 198[.]51[.]100[.]9",
      source_refs: ["S1"],
      observed_at: "2026-12-25T10:00:00Z",
    },
  ],
  source_reported_claims: [
    {
      statement: "CERT-In reported: Advisory A",
      source_refs: ["S1"],
      caveat: "External source claim — requires independent corroboration.",
    },
  ],
  assessments: [{ statement: "Context contains 1 fact and 1 claim.", based_on: ["S1"] }],
  hypotheses: [{ statement: "Candidate ATT&CK T1059", validation_needed: "Confirm telemetry" }],
  alternative_explanations: ["Shared hosting or benign scanner."],
  confidence: { level: "low", rationale: "Unsupported claim flagged." },
  unsupported_claims: [
    { statement: "Referenced citation [S9]", reason: "Does not exist in evidence bundle." },
  ],
  intelligence_gaps: ["Not Established / Not Available: Victimology missing."],
};

describe("v1.2.3 EvidenceGroundedPanel", () => {
  afterEach(() => cleanup());

  it("renders draft banner, confidence rationale, unsupported warning, tabs, and source chips", () => {
    render(
      <EvidenceGroundedPanel
        data={SAMPLE}
        citations={[
          { label: "Advisory A", source_name: "CERT-In", observed_at: "2026-12-25T10:00:00Z" },
        ]}
      />
    );

    expect(screen.getByText("AI Draft — Needs Analyst Review")).toBeTruthy();
    expect(screen.getByText(/Confidence: LOW/i)).toBeTruthy();
    expect(screen.getByText("Unsupported")).toBeTruthy();
    expect(screen.getByText(/\[S9\]/)).toBeTruthy();
    expect(screen.getByText(/\[S1\] Advisory A/)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Verified Facts/i }));
    expect(screen.getByText(/198\[\.\]51\[\.\]100\[\.\]9/)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Source Claims/i }));
    expect(screen.getByText(/CERT-In reported: Advisory A/)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Intelligence Gaps/i }));
    expect(screen.getByText(/Not Established \/ Not Available/)).toBeTruthy();
  });
});
