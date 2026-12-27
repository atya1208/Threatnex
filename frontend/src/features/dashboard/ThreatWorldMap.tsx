import { useMemo, useState } from "react";

export interface MapThreatItem {
  id: string;
  title: string;
  region: string;
  severity: string;
  entity_type: string;
  route: string;
}

interface RegionNode {
  id: string;
  label: string;
  cx: number;
  cy: number;
  color: string;
  matchKeys: string[];
}

const REGION_NODES: RegionNode[] = [
  { id: "india", label: "India & South Asia", cx: 688, cy: 222, color: "#0f766e", matchKeys: ["india", "south_asia", "cert", "apac"] },
  { id: "na", label: "North America", cx: 215, cy: 145, color: "#dc2626", matchKeys: ["us", "usa", "north_america", "america", "cisa"] },
  { id: "eu", label: "Europe", cx: 515, cy: 122, color: "#ea580c", matchKeys: ["eu", "europe", "uk", "enisa", "global"] },
  { id: "me", label: "Middle East", cx: 590, cy: 192, color: "#ea580c", matchKeys: ["middle_east", "me"] },
  { id: "ea", label: "East Asia", cx: 790, cy: 162, color: "#dc2626", matchKeys: ["east_asia", "china", "japan", "korea", "asia"] },
  { id: "sa", label: "South America", cx: 305, cy: 305, color: "#ca8a04", matchKeys: ["south_america", "latam"] },
  { id: "af", label: "Africa", cx: 525, cy: 268, color: "#0f766e", matchKeys: ["africa"] },
  { id: "oc", label: "Oceania", cx: 830, cy: 325, color: "#2563eb", matchKeys: ["oceania", "australia"] },
];

function markerColor(items: MapThreatItem[], defaultColor: string): string {
  if (items.some((i) => i.severity.toLowerCase() === "critical")) return "#dc2626";
  if (items.some((i) => i.severity.toLowerCase() === "high")) return "#ea580c";
  return defaultColor;
}

export function ThreatWorldMap({
  threats,
  onNavigate,
}: {
  threats: MapThreatItem[];
  onNavigate?: (route: string) => void;
}) {
  const [selectedRegionId, setSelectedRegionId] = useState<string>("india");

  const grouped = useMemo(() => {
    const map: Record<string, MapThreatItem[]> = {};
    for (const node of REGION_NODES) map[node.id] = [];
    for (const t of threats) {
      const reg = (t.region || "global").toLowerCase();
      const matched =
        REGION_NODES.find((n) => n.matchKeys.some((k) => reg.includes(k))) ??
        REGION_NODES[0];
      map[matched.id].push(t);
    }
    return map;
  }, [threats]);

  const activeNode = REGION_NODES.find((n) => n.id === selectedRegionId) ?? REGION_NODES[0];
  const activeItems = grouped[activeNode.id] ?? [];

  return (
    <div className="sub-card world-map-card" aria-label="Live Threat World Map">
      <div className="sub-card-header">
        <div>
          <h3 className="sub-card-title">Regional Threat Heatmap</h3>
          <p className="revision-meta">
            Select a highlighted region to inspect correlated feeds, advisories, and IOCs.
          </p>
        </div>
        <div className="flag-row">
          <span className="tiny-pill" style={{ color: "#dc2626" }}>● Critical</span>
          <span className="tiny-pill" style={{ color: "#ea580c" }}>● High</span>
          <span className="tiny-pill" style={{ color: "#0f766e" }}>● India / Regional</span>
        </div>
      </div>

      <div className="world-map-grid">
        <div className="world-map-svg-wrap">
          <svg
            viewBox="0 0 1000 440"
            width="100%"
            role="img"
            aria-label="Interactive regional threat heatmap"
          >
            {/* Subtle graticule lines for executive SOC presentation */}
            <g stroke="var(--border-subtle)" strokeWidth="0.5" opacity="0.45">
              <line x1="0" y1="110" x2="1000" y2="110" strokeDasharray="3 5" />
              <line x1="0" y1="220" x2="1000" y2="220" strokeDasharray="3 5" />
              <line x1="0" y1="330" x2="1000" y2="330" strokeDasharray="3 5" />
              <line x1="250" y1="0" x2="250" y2="440" strokeDasharray="3 5" />
              <line x1="500" y1="0" x2="500" y2="440" strokeDasharray="3 5" />
              <line x1="750" y1="0" x2="750" y2="440" strokeDasharray="3 5" />
            </g>

            {/* Clean stylized real-world continent silhouettes (zero paid keys / zero external assets) */}
            <g
              fill="color-mix(in srgb, var(--border-subtle) 55%, var(--bg-surface))"
              stroke="var(--border-strong)"
              strokeWidth="0.9"
              strokeLinejoin="round"
            >
              {/* North America */}
              <path d="M98,62 L134,48 L186,44 L236,52 L286,70 L328,88 L302,110 L294,132 L274,148 L256,174 L240,192 L222,208 L208,224 L196,216 L184,196 L168,184 L152,162 L132,146 L112,126 L88,108 L78,86 Z" />
              {/* Greenland */}
              <path d="M312,26 L368,22 L396,42 L374,66 L334,74 L306,54 Z" />
              {/* Central America */}
              <path d="M222,208 L242,218 L258,238 L248,248 L230,232 L216,220 Z" />
              {/* South America */}
              <path d="M256,246 L296,242 L332,260 L358,292 L352,326 L334,358 L314,394 L292,412 L278,396 L272,356 L262,318 L248,284 Z" />
              {/* Europe */}
              <path d="M454,84 L488,72 L528,66 L562,76 L584,96 L576,120 L552,138 L528,144 L504,146 L486,154 L468,150 L458,136 L466,118 L448,104 Z" />
              {/* UK & Ireland */}
              <path d="M448,96 L462,92 L466,112 L452,116 Z" />
              {/* Africa */}
              <path d="M456,172 L502,164 L548,172 L582,196 L596,232 L582,272 L564,316 L544,356 L516,368 L496,342 L488,298 L474,258 L450,234 L440,204 Z" />
              {/* Madagascar */}
              <path d="M598,314 L608,308 L612,334 L600,342 Z" />
              {/* Asia & Middle East */}
              <path d="M562,84 L624,62 L706,56 L792,66 L868,84 L892,108 L866,136 L838,162 L818,192 L784,216 L754,230 L726,226 L706,246 L688,266 L674,244 L658,224 L636,214 L610,218 L586,204 L570,180 L558,156 L574,132 L564,108 Z" />
              {/* Japan */}
              <path d="M846,150 L862,144 L868,168 L854,182 Z" />
              {/* Southeast Asia Islands */}
              <path d="M744,254 L782,258 L802,274 L768,280 L740,268 Z" />
              {/* Australia & Oceania */}
              <path d="M776,294 L828,286 L876,304 L886,338 L864,366 L818,368 L784,350 L768,322 Z" />
              <path d="M904,358 L918,350 L922,374 L908,382 Z" />
            </g>

            {/* India highlight contour for quick CTI analyst orientation */}
            <path
              d="M668,194 L696,192 L712,214 L694,252 L678,244 L662,216 Z"
              fill="rgba(15, 118, 110, 0.22)"
              stroke="#0f766e"
              strokeWidth="1.2"
            />

            {REGION_NODES.map((node) => {
              const items = grouped[node.id] ?? [];
              const hasSignals = items.length > 0;
              const isSelected = node.id === selectedRegionId;
              const fill = markerColor(items, node.color);
              const radius = hasSignals ? Math.min(16, 6 + items.length * 1.4) : 4.5;
              return (
                <g
                  key={node.id}
                  style={{ cursor: "pointer" }}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.label}: ${items.length} signal(s)`}
                  onClick={() => setSelectedRegionId(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") setSelectedRegionId(node.id);
                  }}
                >
                  {isSelected && (
                    <circle
                      cx={node.cx}
                      cy={node.cy}
                      r={radius + 6}
                      fill="none"
                      stroke={fill}
                      strokeWidth="1.8"
                      opacity="0.65"
                    />
                  )}
                  <circle
                    cx={node.cx}
                    cy={node.cy}
                    r={radius}
                    fill={fill}
                    opacity={hasSignals ? 0.92 : 0.45}
                    stroke="#ffffff"
                    strokeWidth="1"
                  />
                  {hasSignals && (
                    <text
                      x={node.cx}
                      y={node.cy + 3.5}
                      textAnchor="middle"
                      fontSize="9.5"
                      fontWeight="700"
                      fill="#ffffff"
                    >
                      {items.length}
                    </text>
                  )}
                  <title>{`${node.label}: ${items.length} signal(s)`}</title>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="world-map-panel" aria-label={`Threats in ${activeNode.label}`}>
          <div className="sub-card-header">
            <strong>{activeNode.label}</strong>
            <span className="tiny-pill tiny-pill-muted">{activeItems.length} signal(s)</span>
          </div>
          {activeItems.length === 0 ? (
            <p className="muted-line">No recent ingested signals mapped to {activeNode.label}.</p>
          ) : (
            <ul className="revision-list">
              {activeItems.slice(0, 6).map((item) => (
                <li key={item.id} className="revision-item">
                  <div className="revision-top">
                    <span className="tiny-pill tiny-pill-muted">{item.entity_type}</span>
                    <span className="tiny-pill">{item.severity.toUpperCase()}</span>
                  </div>
                  <div className="revision-desc">{item.title}</div>
                  {onNavigate && (
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => onNavigate(item.route.replace(/^#\/?/, ""))}
                    >
                      Inspect
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </aside>
      </div>
    </div>
  );
}
