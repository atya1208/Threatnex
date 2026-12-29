export interface BriefChip {
  label: string;
  kind: "ioc" | "advisory";
}

interface TodayBriefCardProps {
  delta24h?: number;
  indiaHighAlerts?: number;
  watchlistHits?: number;
  themes?: string[];
  chips?: BriefChip[];
  tlp?: string;
}

function defangText(raw: string): string {
  return raw
    .trim()
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

export function TodayBriefCard({
  delta24h = 0,
  indiaHighAlerts = 0,
  watchlistHits = 0,
  themes = ["Phishing", "KEV Exploits", "Ransomware"],
  chips = [],
  tlp = "TLP:AMBER",
}: TodayBriefCardProps) {
  return (
    <article
      className="sub-card"
      aria-label="Today's Intelligence Brief"
      style={{
        display: "grid",
        gap: "0.65rem",
        padding: "1rem 1.15rem",
        border: "1px solid var(--tnx-border-default, #334155)",
        borderLeft: "3px solid var(--tnx-brand-accent, #14b8a6)",
      }}
    >
      <div className="sub-card-header" style={{ alignItems: "center", gap: "0.5rem" }}>
        <h3 className="sub-card-title" style={{ margin: 0 }}>
          Today&rsquo;s Intelligence Brief
        </h3>
        <div style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
          <span className="tiny-pill tiny-pill-muted">Local Data</span>
          <span className="tiny-pill">{tlp}</span>
        </div>
      </div>

      <div className="flag-row">
        <span className="tiny-pill">24h Delta: +{delta24h}</span>
        <span className="tiny-pill">India High Alerts: {indiaHighAlerts}</span>
        <span className="tiny-pill">Watchlist Hits: {watchlistHits}</span>
      </div>

      <div className="revision-meta">
        Top themes: {themes.join(" · ")}
      </div>

      {chips.length > 0 && (
        <div className="flag-row" aria-label="Linked IOC and advisory chips">
          {chips.map((chip, idx) => (
            <span
              key={`${chip.kind}-${idx}`}
              className="tiny-pill"
              data-testid={chip.kind === "ioc" ? "brief-ioc-chip" : "brief-advisory-chip"}
            >
              {chip.kind === "ioc" ? defangText(chip.label) : chip.label}
            </span>
          ))}
        </div>
      )}
    </article>
  );
}
