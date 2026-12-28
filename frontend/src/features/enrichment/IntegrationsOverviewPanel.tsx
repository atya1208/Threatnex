import { useState } from "react";

interface IntegrationSectionItem {
  id: string;
  section:
    | "Feed Providers"
    | "Enrichment Providers"
    | "Webhooks"
    | "STIX / TAXII"
    | "AI / Local Models";
  name: string;
  status: "Active" | "Offline Fallback" | "Key Optional";
  envVar: string;
  maskedKey: string | null;
  schedule: string;
  retries: number;
}

const DEFAULT_INTEGRATIONS: readonly IntegrationSectionItem[] = [
  {
    id: "feeds-core",
    section: "Feed Providers",
    name: "6-Tier Source Catalog (92 Sources)",
    status: "Active",
    envVar: "NONE (Public HTTPS)",
    maskedKey: null,
    schedule: "6h",
    retries: 2,
  },
  {
    id: "enr-byok",
    section: "Enrichment Providers",
    name: "VirusTotal / AbuseIPDB / GreyNoise / MalwareBazaar",
    status: "Key Optional",
    envVar: "VT_API_KEY / ABUSEIPDB_API_KEY",
    maskedKey: null,
    schedule: "On-demand (24h TTL)",
    retries: 1,
  },
  {
    id: "webhooks-hmac",
    section: "Webhooks",
    name: "Outbound HMAC Webhooks",
    status: "Key Optional",
    envVar: "WEBHOOK_SECRET_ENV",
    maskedKey: null,
    schedule: "Event-driven",
    retries: 2,
  },
  {
    id: "stix-taxii",
    section: "STIX / TAXII",
    name: "STIX 2.1 / TAXII 2.1 Exchange",
    status: "Active",
    envVar: "TAXII_SECRET_ENV",
    maskedKey: null,
    schedule: "12h",
    retries: 1,
  },
  {
    id: "ai-local",
    section: "AI / Local Models",
    name: "Local Ollama / OpenAI-Compatible Runtime",
    status: "Offline Fallback",
    envVar: "OLLAMA_BASE_URL",
    maskedKey: null,
    schedule: "On-demand",
    retries: 1,
  },
];

interface IntegrationsOverviewPanelProps {
  role: "admin" | "analyst" | "viewer";
}

export function IntegrationsOverviewPanel({ role }: IntegrationsOverviewPanelProps) {
  const canConfigure = role === "admin";
  const [selected, setSelected] = useState<IntegrationSectionItem | null>(null);
  const [retryCount, setRetryCount] = useState(1);
  const [schedule, setSchedule] = useState("6h");
  const [notice, setNotice] = useState<string | null>(null);

  const openDrawer = (item: IntegrationSectionItem) => {
    setSelected(item);
    setRetryCount(item.retries);
    setSchedule(item.schedule);
    setNotice(null);
  };

  return (
    <section
      aria-label="Integrations Overview"
      style={{
        display: "grid",
        gap: "var(--tnx-space-4, 1rem)",
        color: "var(--tnx-text-primary, #f8fafc)",
      }}
    >
      {/* 4 Summary Cards */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: "0.65rem",
        }}
      >
        <div className="sub-card">
          <span className="revision-meta">Sections</span>
          <strong style={{ display: "block", fontSize: "1.25rem" }}>5</strong>
        </div>
        <div className="sub-card">
          <span className="revision-meta">Zero-Key Offline</span>
          <strong style={{ display: "block", fontSize: "1.25rem" }}>Enabled</strong>
        </div>
        <div className="sub-card">
          <span className="revision-meta">Cache TTL</span>
          <strong style={{ display: "block", fontSize: "1.25rem" }}>86400s</strong>
        </div>
        <div className="sub-card">
          <span className="revision-meta">Secret Posture</span>
          <strong style={{ display: "block", fontSize: "1.25rem" }}>Masked Only</strong>
        </div>
      </div>

      {/* 5 Sections */}
      <div style={{ display: "grid", gap: "0.6rem" }}>
        {DEFAULT_INTEGRATIONS.map((item) => (
          <article
            key={item.id}
            className="sub-card"
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "0.6rem",
            }}
          >
            <div>
              <strong>{item.section}</strong>
              <div className="revision-meta">
                {item.name} · {item.envVar}
              </div>
            </div>
            <div className="action-row">
              <span className="tiny-pill">{item.status}</span>
              <button
                type="button"
                className="btn-neon btn-neon-cyan"
                onClick={() => openDrawer(item)}
              >
                {canConfigure ? "Configure" : "Inspect"}
              </button>
            </div>
          </article>
        ))}
      </div>

      {/* Slide-Over Config Drawer (zero secret persistence) */}
      {selected && (
        <aside
          role="dialog"
          aria-modal="true"
          aria-label={`${selected.section} configuration drawer`}
          className="sub-card"
          style={{
            border: "1px solid var(--tnx-brand-accent, #22d3ee)",
            display: "grid",
            gap: "0.65rem",
          }}
        >
          <div className="sub-card-header">
            <h3 className="sub-card-title" style={{ margin: 0 }}>
              {selected.section}
            </h3>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setSelected(null)}
            >
              Close
            </button>
          </div>
          <div className="revision-meta">
            Auth Env Reference: <code>{selected.envVar}</code> · Masked Key:{" "}
            <code>{selected.maskedKey ?? "Not Set"}</code>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem" }}>
            <label style={{ fontSize: "0.82rem" }}>
              Schedule{" "}
              <input
                type="text"
                disabled={!canConfigure}
                value={schedule}
                onChange={(e) => setSchedule(e.target.value)}
                className="filter-input"
              />
            </label>
            <label style={{ fontSize: "0.82rem" }}>
              Retries{" "}
              <input
                type="number"
                min={0}
                max={5}
                disabled={!canConfigure}
                value={retryCount}
                onChange={(e) => setRetryCount(Number(e.target.value))}
                className="filter-input"
              />
            </label>
          </div>
          {canConfigure ? (
            <button
              type="button"
              className="btn-neon btn-neon-emerald"
              style={{ width: "fit-content" }}
              onClick={() =>
                setNotice(`Updated in-memory preview for ${selected.section} (no secrets stored).`)
              }
            >
              Save Preview Settings
            </button>
          ) : (
            <span className="tiny-pill">Read-only ({role}) — Admin required to edit</span>
          )}
          {notice && <div role="status">{notice}</div>}
        </aside>
      )}
    </section>
  );
}
