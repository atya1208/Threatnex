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
  { id: "india", label: "India & South Asia", cx: 565, cy: 196, color: "#0f766e", matchKeys: ["india", "south_asia", "cert", "apac"] },
  { id: "na", label: "North America", cx: 185, cy: 138, color: "#dc2626", matchKeys: ["us", "usa", "north_america", "america", "cisa"] },
  { id: "eu", label: "Europe", cx: 430, cy: 118, color: "#ea580c", matchKeys: ["eu", "europe", "uk", "enisa", "global"] },
  { id: "me", label: "Middle East", cx: 495, cy: 175, color: "#ea580c", matchKeys: ["middle_east", "me"] },
  { id: "ea", label: "East Asia", cx: 655, cy: 145, color: "#dc2626", matchKeys: ["east_asia", "china", "japan", "korea", "asia"] },
  { id: "sa", label: "South America", cx: 255, cy: 255, color: "#ca8a04", matchKeys: ["south_america", "latam"] },
  { id: "af", label: "Africa", cx: 440, cy: 225, color: "#0f766e", matchKeys: ["africa"] },
  { id: "oc", label: "Oceania", cx: 690, cy: 268, color: "#2563eb", matchKeys: ["oceania", "australia"] },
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
          <h3 className="sub-card-title">Live Threat World Map</h3>
          <p className="revision-meta">
            Zero-cost regional threat telemetry from ingested feeds, CERT-In, and IOCs. Click a marker to inspect.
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
            viewBox="0 0 820 340"
            width="100%"
            role="img"
            aria-label="Interactive regional threat map"
          >
            {/* Subtle stylized continents (lightweight native SVG, ₹0 budget) */}
            <g fill="var(--bg-elevated)" stroke="var(--border-subtle)" strokeWidth="1.2">
              {/* North America */}
              <path d="M90,65 L250,55 L285,110 L245,155 L195,180 L145,165 L110,120 Z" />
              {/* South America */}
              <path d="M210,195 L275,200 L295,245 L265,305 L225,295 L205,240 Z" />
              {/* Europe */}
              <path d="M385,75 L475,70 L490,125 L430,145 L380,125 Z" />
              {/* Africa */}
              <path d="M385,155 L465,150 L500,205 L470,285 L415,280 L385,220 Z" />
              {/* Middle East + Asia */}
              <path d="M475,140 L545,120 L690,85 L735,145 L675,210 L595,205 L565,235 L520,195 L485,175 Z" />
              {/* Oceania */}
              <path d="M645,245 L725,240 L745,285 L685,295 L645,275 Z" />
            </g>

            {REGION_NODES.map((node) => {
              const items = grouped[node.id] ?? [];
              const fill = markerColor(items, node.color);
              const isSelected = node.id === selectedRegionId;
              const radius = Math.min(18, 7 + items.length * 1.6);
              return (
                <g
                  key={node.id}
                  style={{ cursor: "pointer" }}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.label}: ${items.length} threat(s)`}
                  onClick={() => setSelectedRegionId(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") setSelectedRegionId(node.id);
                  }}
                >
                  {isSelected && (
                    <circle cx={node.cx} cy={node.cy} r={radius + 6} fill="none" stroke={fill} strokeWidth="2" opacity="0.55" />
                  )}
                  <circle cx={node.cx} cy={node.cy} r={radius} fill={fill} opacity={items.length > 0 ? 0.88 : 0.45} />
                  <text
                    x={node.cx}
                    y={node.cy + 4}
                    textAnchor="middle"
                    fontSize="10"
                    fontWeight="700"
                    fill="#ffffff"
                  >
                    {items.length}
                  </text>
                  <title>{`${node.label}: ${items.length} signal(s)`}</title>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="world-map-panel" aria-label={`Threats in ${activeNode.label}`}>
          <div className="sub-card-header">
            <strong>{activeNode.label}</strong>
            <span className="tiny-pill tiny-pill-muted">{activeItems.length} signals</span>
          </div>
          {activeItems.length === 0 ? (
            <p className="muted-line">No recent ingested signals mapped to this region yet.</p>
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
