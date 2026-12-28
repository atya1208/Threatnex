function defangDisplay(raw: string): string {
  return raw
    .trim()
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

interface EntityPillProps {
  entityType: string;
  value: string;
  defang?: boolean;
}

export function EntityPill({ entityType, value, defang = false }: EntityPillProps) {
  const display = defang ? defangDisplay(value) : value;
  return (
    <span
      data-testid="entity-pill"
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.3rem",
        padding: "0.18rem 0.55rem",
        borderRadius: "9999px",
        fontSize: "0.74rem",
        background: "var(--tnx-bg-elevated, #1e293b)",
        color: "var(--tnx-text-primary, #f8fafc)",
        border: "1px solid var(--tnx-border-default, #334155)",
      }}
    >
      <span style={{ color: "var(--tnx-text-muted, #94a3b8)", textTransform: "uppercase" }}>
        {entityType}
      </span>
      <code>{display}</code>
    </span>
  );
}
