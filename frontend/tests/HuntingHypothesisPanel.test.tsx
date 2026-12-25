import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { HuntingHypothesisPanel } from "../src/features/ai-assistant/HuntingHypothesisPanel";
import type { HuntingHypothesisOutputData } from "../src/features/ai-assistant/HuntingHypothesisPanel";

const SAMPLE: HuntingHypothesisOutputData = {
  banner: "AI Draft — Needs Analyst Review",
  validation_warning: "Untested — Validate in Lab/SIEM Before Production",
  hypotheses: [
    {
      id: "H1",
      title: "Execution & C2 Hypothesis",
      statement: "Suspicious T1059 activity may appear in endpoint telemetry.",
      mitre_techniques: [{ technique_id: "T1059", name: "Command Interpreter" }],
      required_telemetry: ["Sysmon Event ID 1", "DNS logs"],
      false_positive_notes: ["IT admin scripts"],
      validation_steps: ["Query last 14 days in staging SIEM."],
      confidence: { level: "medium", rationale: "Single source." },
    },
  ],
  detection_drafts: [
    {
      rule_type: "sigma",
      title: "Draft Sigma",
      status: "draft_untested",
      rule_body: "title: Draft Sigma\nstatus: experimental",
    },
    {
      rule_type: "yara",
      title: "Draft YARA",
      status: "draft_untested",
      rule_body: "rule draft_yara { condition: true }",
    },
  ],
  intelligence_gaps: ["No internal telemetry attached."],
};

describe("v1.2.6 HuntingHypothesisPanel", () => {
  afterEach(() => cleanup());

  it("renders hypothesis cards, telemetry checklist, rule tabs, warning, and handoff", () => {
    render(
      <HuntingHypothesisPanel runId="run-1" data={SAMPLE} canMutate={true} csrfToken="csrf-123" />
    );

    expect(screen.getByText("AI Draft — Needs Analyst Review")).toBeTruthy();
    expect(screen.getByText("Untested — Validate in Lab/SIEM Before Production")).toBeTruthy();
    expect(screen.getByText(/\[H1\] Execution & C2 Hypothesis/)).toBeTruthy();
    expect(screen.getByText(/Sysmon Event ID 1/)).toBeTruthy();
    expect(screen.getByText(/title: Draft Sigma/)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "YARA" }));
    expect(screen.getByText(/rule draft_yara/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Link to Hunting Room" })).toBeTruthy();
  });

  it("keeps viewer read-only without Hunting Room handoff button", () => {
    render(<HuntingHypothesisPanel runId="run-1" data={SAMPLE} canMutate={false} csrfToken={null} />);
    expect(screen.getByText(/Read-only viewer role/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Link to Hunting Room" })).toBeNull();
  });
});
