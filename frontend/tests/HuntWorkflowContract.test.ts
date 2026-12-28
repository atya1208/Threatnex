import { describe, expect, it } from "vitest";
import {
  HUNT_WORKFLOW_STAGES,
  isAdjacentStageTransition,
  isDefangedIndicator,
} from "../src/features/hunting/huntWorkflowContract";

describe("huntWorkflowContract", () => {
  it("defines 10 ordered stages and validates adjacent transitions", () => {
    expect(HUNT_WORKFLOW_STAGES).toHaveLength(10);
    expect(HUNT_WORKFLOW_STAGES[0]).toBe("hypothesis_framing");
    expect(HUNT_WORKFLOW_STAGES[9]).toBe("closure_and_retrospective");
    expect(isAdjacentStageTransition("hypothesis_framing", "scope_and_window")).toBe(true);
    expect(isAdjacentStageTransition("hypothesis_framing", "evidence_pinning")).toBe(false);
  });

  it("rejects raw clickable URLs as non-defanged", () => {
    expect(isDefangedIndicator("hxxp://portal-verify[.]example")).toBe(true);
    expect(isDefangedIndicator("http://portal-verify.example")).toBe(false);
    expect(isDefangedIndicator("https://portal-verify.example")).toBe(false);
  });
});
