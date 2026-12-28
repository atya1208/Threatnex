export interface SectionTabItem {
  id: string;
  label: string;
  count?: number;
}

interface SectionTabsProps {
  tabs: ReadonlyArray<SectionTabItem>;
  activeId: string;
  onChange: (id: string) => void;
  ariaLabel?: string;
}

export function SectionTabs({
  tabs,
  activeId,
  onChange,
  ariaLabel = "Section tabs",
}: SectionTabsProps) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      style={{ display: "flex", flexWrap: "wrap", gap: "0.4rem" }}
    >
      {tabs.map((tab) => {
        const active = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            className={`tab-btn ${active ? "tab-btn-active" : ""}`}
            onClick={() => onChange(tab.id)}
          >
            {tab.label}
            {typeof tab.count === "number" ? ` (${tab.count})` : ""}
          </button>
        );
      })}
    </div>
  );
}
