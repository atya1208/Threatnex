export type ConfidenceLevel = "High" | "Medium" | "Low" | "Unassessed";

const CONFIDENCE_STYLE: Record<ConfidenceLevel, { fg: string; prefix: string }> = {
  High: { fg: "var(--tnx-brand-accent, #22d3ee)", prefix: "●" },
  Medium: { fg: "var(--tnx-sev-medium, #eab308)", prefix: "◐" },
  Low: { fg: "var(--tnx-text-muted, #94a3b8)", prefix: "○" },
  Unassessed: { fg: "var(--tnx-text-muted, #94a3b8)", prefix: "–" },
};

export function ConfidenceBadge({ level }: { level: ConfidenceLevel }) {
  const s = CONFIDENCE_STYLE[level];
  return (
    <span
      data-testid={`confidence-badge-${level.toLowerCase()}`}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.3rem",
        padding: "0.15rem 0.5rem",
        borderRadius: "9999px",
        fontSize: "0.72rem",
        fontWeight: 600,
        color: s.fg,
        border: "1px solid var(--tnx-border-default, #334155)",
      }}
    >
      <span aria-hidden="true">{s.prefix}</span>
      Confidence: {level}
    </span>
  );
}
