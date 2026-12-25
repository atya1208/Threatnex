import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ReportCopilotPanel } from "../src/features/ai-assistant/ReportCopilotPanel";
import type { CopilotOutputData } from "../src/features/ai-assistant/ReportCopilotPanel";

const SAMPLE: CopilotOutputData = {
  banner: "AI Draft — Needs Analyst Review",
  mode: "plain_english_briefing",
  mitre_suggestions: [
    {
      technique_id: "T1059",
      name: "Command and Scripting Interpreter",
      review_label: "AI Draft — Needs Analyst Review",
      source_refs: ["S1"],
    },
  ],
  report_sections: [
    {
      key: "executive_summary",
      heading: "Executive Summary",
      epistemic_label: "hypothesis",
      body: "Draft summary",
    },
  ],
};

describe("v1.2.5 ReportCopilotPanel", () => {
  afterEach(() => cleanup());

  it("renders modes, ATT&CK draft cards, and immutability warning on approved target", () => {
    render(
      <ReportCopilotPanel
        runId="run-1"
        data={SAMPLE}
        reports={[
          {
            id: "rpt-approved",
            report_number: "TNX-RPT-2026-0001",
            title: "Approved Brief",
            workflow_status: "approved",
          },
        ]}
        canMutate={true}
        csrfToken="csrf-123"
      />
    );

    expect(screen.getByText(/Report Copilot · AI Draft — Needs Analyst Review/i)).toBeTruthy();
    expect(screen.getByText(/T1059: Command and Scripting Interpreter/i)).toBeTruthy();
    expect(screen.getByLabelText("Copilot mode")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Copilot target report"), {
      target: { value: "rpt-approved" },
    });
    expect(screen.getByText(/Approved reports are immutable/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Send Draft to Report Studio" })).toBeTruthy();
  });

  it("keeps viewer read-only without Report Studio handoff button", () => {
    render(
      <ReportCopilotPanel
        runId="run-1"
        data={SAMPLE}
        reports={[]}
        canMutate={false}
        csrfToken={null}
      />
    );
    expect(screen.getByText(/Read-only viewer role/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Send Draft to Report Studio" })).toBeNull();
  });
});
