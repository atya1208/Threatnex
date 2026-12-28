import type { ReactNode } from "react";

export type NormalizedSeverity = "Low" | "Moderate" | "High" | "Critical";

const SEVERITY_COLORS: Record<NormalizedSeverity, { fg: string; bg: string; border: string }> = {
  Low: {
    fg: "var(--tnx-sev-low, #3b82f6)",
    bg: "rgba(59, 130, 246, 0.14)",
    border: "rgba(59, 130, 246, 0.45)",
  },
  Moderate: {
    fg: "var(--tnx-sev-medium, #eab308)",
    bg: "rgba(234, 179, 8, 0.14)",
    border: "rgba(234, 179, 8, 0.45)",
  },
  High: {
    fg: "var(--tnx-sev-high, #f97316)",
    bg: "rgba(249, 115, 22, 0.14)",
    border: "rgba(249, 115, 22, 0.45)",
  },
  Critical: {
    fg: "var(--tnx-sev-critical, #ef4444)",
    bg: "rgba(239, 68, 68, 0.14)",
    border: "rgba(239, 68, 68, 0.45)",
  },
};

export function SeverityBadge({ level }: { level: NormalizedSeverity }) {
  const palette = SEVERITY_COLORS[level];
  return (
    <span
      data-testid={`severity-badge-${level.toLowerCase()}`}
      style={{
        display: "inline-flex",
        alignItems: "center",
        padding: "0.15rem 0.5rem",
        borderRadius: "9999px",
        fontSize: "0.72rem",
        fontWeight: 600,
        color: palette.fg,
        background: palette.bg,
        border: `1px solid ${palette.border}`,
      }}
    >
      {level}
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <header
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        justifyContent: "space-between",
        gap: "0.75rem",
        padding: "0.9rem 1rem",
        borderRadius: "var(--tnx-radius-lg, 12px)",
        background: "var(--tnx-bg-surface, #111827)",
        border: "1px solid var(--tnx-border-default, #334155)",
      }}
    >
      <div>
        <h2 style={{ margin: 0, color: "var(--tnx-text-primary, #f8fafc)" }}>{title}</h2>
        {subtitle && (
          <p style={{ margin: "0.2rem 0 0", color: "var(--tnx-text-muted, #94a3b8)" }}>
            {subtitle}
          </p>
        )}
      </div>
      {actions && <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>{actions}</div>}
    </header>
  );
}

export function Card({
  title,
  children,
  ariaLabel,
}: {
  title?: string;
  children: ReactNode;
  ariaLabel?: string;
}) {
  return (
    <section
      aria-label={ariaLabel ?? title}
      style={{
        padding: "0.95rem",
        borderRadius: "var(--tnx-radius-md, 8px)",
        background: "var(--tnx-bg-surface, #111827)",
        border: "1px solid var(--tnx-border-default, #334155)",
        display: "grid",
        gap: "0.5rem",
      }}
    >
      {title && (
        <h3 style={{ margin: 0, fontSize: "0.95rem", color: "var(--tnx-text-primary, #f8fafc)" }}>
          {title}
        </h3>
      )}
      {children}
    </section>
  );
}

export function KpiCard({
  label,
  value,
  meta,
}: {
  label: string;
  value: string | number;
  meta?: string;
}) {
  return (
    <div
      style={{
        padding: "0.85rem",
        borderRadius: "var(--tnx-radius-md, 8px)",
        background: "var(--tnx-bg-surface, #111827)",
        border: "1px solid var(--tnx-border-default, #334155)",
        display: "grid",
        gap: "0.2rem",
      }}
    >
      <span style={{ fontSize: "0.76rem", color: "var(--tnx-text-muted, #94a3b8)" }}>{label}</span>
      <strong style={{ fontSize: "1.35rem", color: "var(--tnx-text-primary, #f8fafc)" }}>
        {value}
      </strong>
      {meta && (
        <span style={{ fontSize: "0.72rem", color: "var(--tnx-text-secondary, #cbd5e1)" }}>
          {meta}
        </span>
      )}
    </div>
  );
}
