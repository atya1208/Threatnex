import type { ReactNode } from "react";

interface FilterBarProps {
  ariaLabel?: string;
  searchValue?: string;
  searchPlaceholder?: string;
  onSearchChange?: (value: string) => void;
  onReset?: () => void;
  children?: ReactNode;
}

export function FilterBar({
  ariaLabel = "Filter controls",
  searchValue = "",
  searchPlaceholder = "Filter...",
  onSearchChange,
  onReset,
  children,
}: FilterBarProps) {
  return (
    <div
      role="region"
      aria-label={ariaLabel}
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: "0.5rem",
        padding: "0.65rem 0.75rem",
        borderRadius: "var(--tnx-radius-md, 8px)",
        background: "var(--tnx-bg-surface, #111827)",
        border: "1px solid var(--tnx-border-default, #334155)",
      }}
    >
      {onSearchChange && (
        <input
          type="search"
          className="filter-input"
          aria-label={searchPlaceholder}
          placeholder={searchPlaceholder}
          value={searchValue}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      )}
      {children}
      {onReset && (
        <button
          type="button"
          className="action-btn action-btn-secondary action-btn-compact"
          onClick={onReset}
        >
          Reset
        </button>
      )}
    </div>
  );
}
