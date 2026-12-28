import { useMemo, useState } from "react";

export type WorkbenchSubView =
  | "library"
  | "new"
  | "drafts"
  | "templates"
  | "report"
  | "exports";

interface WorkbenchViewProps {
  initialSubView?: WorkbenchSubView;
  reportId?: string | null;
}

const REPORT_TYPES = [
  "Daily Threat Brief",
  "Weekly Intelligence Summary",
  "Incident Support Report",
  "Advisory Impact Report",
  "Threat Actor Profile",
  "Malware Profile",
  "Ransomware Activity Report",
  "Phishing / Brand Abuse Report",
  "Vulnerability Watch Report",
  "Executive Cyber Summary",
  "Sector Risk Report",
  "India Regulatory & Advisory Report",
] as const;

const V1_STARTERS = [
  { id: "daily_threat_brief", name: "Daily Threat Brief", tlp: "TLP:AMBER" },
  { id: "incident_support_report", name: "Incident Support Report", tlp: "TLP:AMBER+STRICT" },
  { id: "advisory_impact_report", name: "Advisory Impact Report", tlp: "TLP:GREEN" },
  { id: "threat_actor_profile", name: "Threat Actor Profile", tlp: "TLP:AMBER" },
  { id: "vulnerability_watch_report", name: "Vulnerability Watch Report", tlp: "TLP:GREEN" },
  { id: "india_advisory_digest", name: "India Advisory Digest", tlp: "TLP:GREEN" },
] as const;

const DEFAULT_BLOCKS = [
  "title",
  "executive_summary",
  "scope",
  "key_findings",
  "ioc_table",
  "confidence_assessment",
  "gaps_limitations",
  "recommendations",
  "sources",
] as const;

const EXPORT_ACTIONS = [
  "PDF",
  "DOCX",
  "HTML",
  "CSV Annex",
  "TXT Summary",
  "Internal Share View",
] as const;

function defangIndicator(raw: string): string {
  return raw
    .trim()
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]")
    .replace(/@/g, "[@]");
}

export function WorkbenchView({ initialSubView = "library", reportId = null }: WorkbenchViewProps) {
  const [subView, setSubView] = useState<WorkbenchSubView>(initialSubView);
  const [selectedType, setSelectedType] = useState<string>(REPORT_TYPES[0]);
  const [selectedTemplate, setSelectedTemplate] = useState<string>(V1_STARTERS[0].id);
  const [blocks, setBlocks] = useState<string[]>([...DEFAULT_BLOCKS]);
  const [activeBlock, setActiveBlock] = useState<string>(DEFAULT_BLOCKS[1]);
  const [draftText, setDraftText] = useState<Record<string, string>>({
    executive_summary: "Structured CTI summary ready for analyst verification.",
    gaps_limitations: "IP geolocation alone never confirms targeting.",
  });
  const [rawIocInput, setRawIocInput] = useState("http://portal-verify.example/login");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const defangedIoc = useMemo(() => defangIndicator(rawIocInput), [rawIocInput]);

  const moveBlock = (index: number, delta: number) => {
    const nextIdx = index + delta;
    if (nextIdx < 0 || nextIdx >= blocks.length) return;
    setBlocks((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(index, 1);
      copy.splice(nextIdx, 0, item);
      return copy;
    });
  };

  const tabs: Array<{ id: WorkbenchSubView; label: string }> = [
    { id: "library", label: "Library" },
    { id: "new", label: "New Draft" },
    { id: "drafts", label: "Drafts" },
    { id: "templates", label: "Templates" },
    { id: "exports", label: "Exports" },
  ];

  return (
    <section
      aria-label="Report Studio Workbench"
      style={{
        display: "grid",
        gap: "var(--tnx-space-4, 1rem)",
        color: "var(--tnx-text-primary, #f8fafc)",
        maxWidth: "var(--tnx-layout-max, 1440px)",
        margin: "0 auto",
      }}
    >
      <header
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "0.75rem",
          padding: "1rem",
          borderRadius: "var(--tnx-radius-lg, 12px)",
          background: "var(--tnx-bg-surface, #111827)",
          border: "1px solid var(--tnx-border-default, #334155)",
        }}
      >
        <div>
          <h2 style={{ margin: 0 }}>Report Workbench</h2>
          <p style={{ margin: "0.25rem 0 0", color: "var(--tnx-text-muted, #94a3b8)" }}>
            12 report types · 6 starter templates · evidence-backed drafting
            {reportId ? ` · Report ${reportId}` : ""}
          </p>
        </div>
        <div role="tablist" aria-label="Workbench views" style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={subView === tab.id}
              className={`tab-btn ${subView === tab.id ? "tab-btn-active" : ""}`}
              onClick={() => setSubView(tab.id)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </header>

      {subView === "library" && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))",
            gap: "0.75rem",
          }}
        >
          {REPORT_TYPES.map((type) => (
            <button
              key={type}
              type="button"
              onClick={() => {
                setSelectedType(type);
                setSubView("new");
              }}
              style={{
                textAlign: "left",
                padding: "0.9rem",
                borderRadius: "var(--tnx-radius-md, 8px)",
                background: "var(--tnx-bg-surface, #111827)",
                color: "var(--tnx-text-primary, #f8fafc)",
                border:
                  selectedType === type
                    ? "1px solid var(--tnx-brand-accent, #22d3ee)"
                    : "1px solid var(--tnx-border-default, #334155)",
                cursor: "pointer",
              }}
            >
              <strong>{type}</strong>
            </button>
          ))}
        </div>
      )}

      {subView === "templates" && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
            gap: "0.75rem",
          }}
        >
          {V1_STARTERS.map((tpl) => (
            <div
              key={tpl.id}
              style={{
                padding: "0.9rem",
                borderRadius: "var(--tnx-radius-md, 8px)",
                background: "var(--tnx-bg-surface, #111827)",
                border:
                  selectedTemplate === tpl.id
                    ? "1px solid var(--tnx-brand-primary, #0d9488)"
                    : "1px solid var(--tnx-border-default, #334155)",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: "0.5rem" }}>
                <strong>{tpl.name}</strong>
                <span className="tiny-pill">{tpl.tlp}</span>
              </div>
              <button
                type="button"
                className="btn-neon btn-neon-cyan"
                style={{ marginTop: "0.65rem" }}
                onClick={() => {
                  setSelectedTemplate(tpl.id);
                  setSubView("new");
                }}
              >
                Use Template
              </button>
            </div>
          ))}
        </div>
      )}

      {(subView === "new" || subView === "drafts" || subView === "report") && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(200px, 240px) minmax(0, 1fr) minmax(240px, 300px)",
            gap: "0.75rem",
          }}
        >
          {/* Left Panel: Structure / Reorderable Blocks */}
          <aside
            aria-label="Report section blocks"
            style={{
              padding: "0.85rem",
              borderRadius: "var(--tnx-radius-md, 8px)",
              background: "var(--tnx-bg-surface, #111827)",
              border: "1px solid var(--tnx-border-default, #334155)",
              display: "grid",
              gap: "0.4rem",
              alignContent: "start",
            }}
          >
            <strong>Structure</strong>
            {blocks.map((block, idx) => (
              <div key={block} style={{ display: "flex", alignItems: "center", gap: "0.25rem" }}>
                <button
                  type="button"
                  className={`tab-btn ${activeBlock === block ? "tab-btn-active" : ""}`}
                  style={{ flex: 1, textAlign: "left", fontSize: "0.75rem" }}
                  onClick={() => setActiveBlock(block)}
                >
                  {block.replace(/_/g, " ")}
                </button>
                <button
                  type="button"
                  aria-label={`Move ${block} up`}
                  onClick={() => moveBlock(idx, -1)}
                  style={{ fontSize: "0.7rem", cursor: "pointer" }}
                >
                  ↑
                </button>
                <button
                  type="button"
                  aria-label={`Move ${block} down`}
                  onClick={() => moveBlock(idx, 1)}
                  style={{ fontSize: "0.7rem", cursor: "pointer" }}
                >
                  ↓
                </button>
              </div>
            ))}
          </aside>

          {/* Center Panel: Structured Editor */}
          <div
            style={{
              padding: "0.95rem",
              borderRadius: "var(--tnx-radius-md, 8px)",
              background: "var(--tnx-bg-surface, #111827)",
              border: "1px solid var(--tnx-border-default, #334155)",
              display: "grid",
              gap: "0.65rem",
              alignContent: "start",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "0.5rem" }}>
              <strong>{selectedType} — {activeBlock.replace(/_/g, " ")}</strong>
              <span className="tiny-pill">Template: {selectedTemplate}</span>
            </div>
            <textarea
              aria-label={`Edit ${activeBlock}`}
              rows={8}
              value={draftText[activeBlock] ?? ""}
              onChange={(e) =>
                setDraftText((prev) => ({ ...prev, [activeBlock]: e.target.value }))
              }
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: "var(--tnx-radius-sm, 4px)",
                background: "var(--tnx-bg-canvas, #0b1018)",
                color: "var(--tnx-text-primary, #f8fafc)",
                border: "1px solid var(--tnx-border-default, #334155)",
              }}
            />
          </div>

          {/* Right Panel: Evidence / Artifacts & Defanged IOC Preview */}
          <aside
            aria-label="Evidence and defanged IOC panel"
            style={{
              padding: "0.85rem",
              borderRadius: "var(--tnx-radius-md, 8px)",
              background: "var(--tnx-bg-surface, #111827)",
              border: "1px solid var(--tnx-border-default, #334155)",
              display: "grid",
              gap: "0.6rem",
              alignContent: "start",
            }}
          >
            <strong>Evidence &amp; Artifacts</strong>
            <label style={{ fontSize: "0.78rem", color: "var(--tnx-text-muted, #94a3b8)" }}>
              Indicator (auto-defanged)
              <input
                type="text"
                value={rawIocInput}
                onChange={(e) => setRawIocInput(e.target.value)}
                style={{
                  width: "100%",
                  marginTop: "0.3rem",
                  padding: "0.45rem",
                  borderRadius: "var(--tnx-radius-sm, 4px)",
                  background: "var(--tnx-bg-canvas, #0b1018)",
                  color: "var(--tnx-text-primary, #f8fafc)",
                  border: "1px solid var(--tnx-border-default, #334155)",
                }}
              />
            </label>
            <div
              style={{
                padding: "0.5rem",
                borderRadius: "var(--tnx-radius-sm, 4px)",
                background: "var(--tnx-bg-canvas, #0b1018)",
                border: "1px solid var(--tnx-border-subtle, #1e293b)",
              }}
            >
              <code data-testid="defanged-ioc">{defangedIoc}</code>
            </div>
          </aside>
        </div>
      )}

      {subView === "exports" && (
        <div
          style={{
            padding: "1rem",
            borderRadius: "var(--tnx-radius-md, 8px)",
            background: "var(--tnx-bg-surface, #111827)",
            border: "1px solid var(--tnx-border-default, #334155)",
            display: "grid",
            gap: "0.75rem",
          }}
        >
          <strong>Export &amp; Publish</strong>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
            {EXPORT_ACTIONS.map((fmt) => (
              <button
                key={fmt}
                type="button"
                className="btn-neon btn-neon-emerald"
                onClick={() => setExportNotice(`Prepared ${fmt} export for ${selectedTemplate}.`)}
              >
                Export {fmt}
              </button>
            ))}
          </div>
          {exportNotice && (
            <div role="status" style={{ color: "var(--tnx-brand-accent, #22d3ee)" }}>
              {exportNotice}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
