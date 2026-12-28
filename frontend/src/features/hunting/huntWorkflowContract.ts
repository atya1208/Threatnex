export const HUNT_WORKFLOW_STAGES = [
  "hypothesis_framing",
  "scope_and_window",
  "collection_and_query",
  "telemetry_triage",
  "pivot_and_correlation",
  "evidence_pinning",
  "enrichment_verification",
  "judgment_and_confidence",
  "detection_and_handoff",
  "closure_and_retrospective",
] as const;

export type HuntWorkflowStage = (typeof HUNT_WORKFLOW_STAGES)[number];

export function isAdjacentStageTransition(
  fromStage: HuntWorkflowStage,
  toStage: HuntWorkflowStage
): boolean {
  const src = HUNT_WORKFLOW_STAGES.indexOf(fromStage);
  const dst = HUNT_WORKFLOW_STAGES.indexOf(toStage);
  return src !== -1 && dst !== -1 && Math.abs(dst - src) <= 1;
}

export function isDefangedIndicator(value: string): boolean {
  const lower = value.trim().toLowerCase();
  return !lower.startsWith("http://") && !lower.startsWith("https://");
}
