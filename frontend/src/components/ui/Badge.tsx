type SeverityLevel = "critical" | "high" | "medium" | "low" | "info" | "unknown";
type TlpLevel =
  | "tlp_red"
  | "tlp_amber_strict"
  | "tlp_amber"
  | "tlp_green"
  | "tlp_clear"
  | "unclassified";
type EpistemicKind =
  | "observed_fact"
  | "source_claim"
  | "analyst_assessment"
  | "hypothesis"
  | "unknown";

export function SeverityBadge({ level }: { level: SeverityLevel | string }) {
  const norm = level.toLowerCase();
  const cls =
    norm === "critical"
      ? "sev-critical"
      : norm === "high"
        ? "sev-high"
        : norm === "medium"
          ? "sev-medium"
          : norm === "low" || norm === "info"
            ? "sev-low"
            : "sev-unknown";
  return <span className={`cti-badge ${cls}`}>{norm}</span>;
}

export function TlpBadge({ level }: { level: TlpLevel | string }) {
  const norm = level.toLowerCase();
  const cls =
    norm === "tlp_red"
      ? "tlp-red"
      : norm === "tlp_amber_strict"
        ? "tlp-amber-strict"
        : norm === "tlp_amber"
          ? "tlp-amber"
          : norm === "tlp_green"
            ? "tlp-green"
            : "tlp-clear";
  const label = norm.replace(/^tlp_/, "TLP:").replace(/_/g, "+").toUpperCase();
  return <span className={`cti-badge ${cls}`}>{norm === "unclassified" ? "UNCLASSIFIED" : label}</span>;
}

export function EpistemicBadge({ label }: { label: EpistemicKind | string }) {
  const norm = label.toLowerCase();
  const map: Record<string, { cls: string; text: string }> = {
    observed_fact: { cls: "epistemic-fact", text: "Observed Fact" },
    source_claim: { cls: "epistemic-claim", text: "Source Claim" },
    analyst_assessment: { cls: "epistemic-assessment", text: "Analyst Assessment" },
    hypothesis: { cls: "epistemic-hypothesis", text: "Hypothesis" },
    unknown: { cls: "epistemic-unknown", text: "Not Established" },
  };
  const info = map[norm] ?? map.unknown;
  return <span className={`epistemic-badge ${info.cls}`}>{info.text}</span>;
}

export function AdmiraltyBadge({ tier }: { tier: string }) {
  const letter = (tier.trim()[0] ?? "F").toUpperCase();
  const safeLetter = "ABCDEF".includes(letter) ? letter : "F";
  return (
    <span className="cti-badge admiralty-badge" title={`Admiralty reliability tier ${safeLetter}`}>
      {safeLetter}
    </span>
  );
}

export function StatusBadge({
  tone = "loading",
  label,
}: {
  tone?: "ok" | "warn" | "error" | "loading";
  label: string;
}) {
  const cls =
    tone === "ok"
      ? "status-connected"
      : tone === "warn"
        ? "status-degraded"
        : tone === "error"
          ? "status-unreachable"
          : "status-loading";
  return <span className={`status-badge ${cls}`}>{label}</span>;
}
