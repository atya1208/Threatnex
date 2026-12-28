export type IntelFilterScope =
  | "all"
  | "global"
  | "india"
  | "certin"
  | "watchlist";

export const INTEL_FILTER_OPTIONS: ReadonlyArray<{
  id: IntelFilterScope;
  label: string;
}> = [
  { id: "all", label: "All" },
  { id: "global", label: "Global" },
  { id: "india", label: "India" },
  { id: "certin", label: "CERT-In" },
  { id: "watchlist", label: "Watchlist Matches" },
];

interface IntelFilterBarProps {
  value: IntelFilterScope;
  onChange: (next: IntelFilterScope) => void;
}

export function IntelFilterBar({ value, onChange }: IntelFilterBarProps) {
  return (
    <div
      role="tablist"
      aria-label="Global and India intelligence filter"
      style={{
        display: "flex",
        flexWrap: "wrap",
        gap: "0.4rem",
        alignItems: "center",
      }}
    >
      {INTEL_FILTER_OPTIONS.map((opt) => {
        const active = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            className={`tab-btn ${active ? "tab-btn-active" : ""}`}
            onClick={() => onChange(opt.id)}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
