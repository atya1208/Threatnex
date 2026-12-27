import React, { useMemo, useState } from "react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import worldAtlas from "world-atlas/countries-110m.json";

export interface MapThreatItem {
  id: string;
  title: string;
  region: string;
  severity: string;
  entity_type: string;
  route: string;
}

export interface RegionalSignal {
  id: string;
  region: string;
  lat: number;
  lon: number;
  severity: "critical" | "high" | "medium" | "india";
  count: number;
  items?: Array<{ id?: string; title: string; source?: string; severity?: string; route?: string }>;
}

interface ThreatWorldMapProps {
  signals?: RegionalSignal[];
  threats?: MapThreatItem[];
  onSelectRegion?: (region: string) => void;
  onNavigate?: (route: string) => void;
}

const DEFAULT_MARKERS: RegionalSignal[] = [
  { id: "india", region: "India & South Asia", lat: 22.5, lon: 79.0, severity: "india", count: 0 },
  { id: "us", region: "North America", lat: 39.8, lon: -98.5, severity: "critical", count: 0 },
  { id: "eu", region: "Europe", lat: 50.1, lon: 10.4, severity: "high", count: 0 },
  { id: "cn", region: "East Asia", lat: 35.8, lon: 104.1, severity: "critical", count: 0 },
  { id: "me", region: "Middle East", lat: 25.3, lon: 45.0, severity: "high", count: 0 },
  { id: "au", region: "Oceania", lat: -25.2, lon: 133.7, severity: "medium", count: 0 },
];

const REGION_MATCHERS: Record<string, string[]> = {
  india: ["india", "south_asia", "cert", "apac"],
  us: ["us", "usa", "north_america", "america", "cisa"],
  eu: ["eu", "europe", "uk", "enisa", "global"],
  cn: ["east_asia", "china", "japan", "korea", "asia"],
  me: ["middle_east", "me"],
  au: ["oceania", "australia"],
};

const SEVERITY_COLOR: Record<string, string> = {
  critical: "#EF4444",
  high: "#F97316",
  medium: "#3B82F6",
  india: "#14B8A6",
};

function buildMarkersFromThreats(threats: MapThreatItem[]): RegionalSignal[] {
  const buckets: Record<string, MapThreatItem[]> = {};
  for (const m of DEFAULT_MARKERS) buckets[m.id] = [];

  for (const t of threats) {
    const reg = (t.region || "global").toLowerCase();
    const matchedId =
      Object.entries(REGION_MATCHERS).find(([, keys]) => keys.some((k) => reg.includes(k)))?.[0] ??
      "india";
    buckets[matchedId].push(t);
  }

  return DEFAULT_MARKERS.map((m) => {
    const list = buckets[m.id] ?? [];
    let sev = m.severity;
    if (list.some((i) => (i.severity || "").toLowerCase() === "critical")) sev = "critical";
    else if (list.some((i) => (i.severity || "").toLowerCase() === "high")) sev = "high";
    return {
      ...m,
      severity: sev,
      count: list.length,
      items: list.map((i) => ({
        id: i.id,
        title: i.title,
        source: i.entity_type,
        severity: i.severity,
        route: i.route,
      })),
    };
  });
}

export const ThreatWorldMap: React.FC<ThreatWorldMapProps> = ({
  signals,
  threats,
  onSelectRegion,
  onNavigate,
}) => {
  const markers = useMemo(() => {
    if (signals && signals.length > 0) return signals;
    if (threats && threats.length > 0) return buildMarkersFromThreats(threats);
    return DEFAULT_MARKERS;
  }, [signals, threats]);

  const [selectedId, setSelectedId] = useState<string>(markers[0]?.id ?? "india");
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);

  const { countries, projection, pathGenerator } = useMemo(() => {
    const topo = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<{ name: string }>;
    }>;
    const geo = feature(topo, topo.objects.countries);
    const proj = geoNaturalEarth1().scale(175).translate([480, 255]);
    const path = geoPath().projection(proj);
    return { countries: geo.features, projection: proj, pathGenerator: path };
  }, []);

  const selected = markers.find((m) => m.id === selectedId) ?? markers[0];

  return (
    <div className="threat-map-wrapper" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
        <div>
          <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 600 }}>Global Threat Heatmap</h3>
          <p style={{ margin: "2px 0 0", fontSize: "12px", opacity: 0.7 }}>
            {hoveredCountry
              ? `Country: ${hoveredCountry}`
              : "Click any highlighted region to inspect correlated feeds & IOCs."}
          </p>
        </div>
        <div style={{ display: "flex", gap: "12px", fontSize: "12px" }}>
          <span style={{ color: "#EF4444", fontWeight: 600 }}>● Critical</span>
          <span style={{ color: "#F97316", fontWeight: 600 }}>● High</span>
          <span style={{ color: "#14B8A6", fontWeight: 600 }}>● India / Regional</span>
        </div>
      </div>

      <div
        style={{
          width: "100%",
          borderRadius: "10px",
          overflow: "hidden",
          border: "1px solid var(--border-subtle, #CBD5E1)",
          background: "var(--surface-elevated, #F8FAFC)",
        }}
      >
        <svg viewBox="0 0 960 480" style={{ width: "100%", height: "auto", display: "block" }}>
          {/* Real Natural Earth Country Borders */}
          <g>
            {countries.map((c, idx) => {
              const d = pathGenerator(c) || "";
              const isIndia = String(c.id) === "356" || c.properties?.name === "India";
              return (
                <path
                  key={c.id ?? idx}
                  d={d}
                  fill={isIndia ? "rgba(20, 184, 166, 0.28)" : "rgba(100, 116, 139, 0.18)"}
                  stroke={isIndia ? "#0F766E" : "rgba(100, 116, 139, 0.45)"}
                  strokeWidth={isIndia ? 1.2 : 0.6}
                  style={{ transition: "fill 150ms ease", cursor: "pointer" }}
                  onMouseEnter={() => setHoveredCountry(c.properties?.name ?? null)}
                  onMouseLeave={() => setHoveredCountry(null)}
                  onClick={() => {
                    if (isIndia) {
                      setSelectedId("india");
                      onSelectRegion?.("India & South Asia");
                    }
                  }}
                />
              );
            })}
          </g>

          {/* Accurate Lat/Lon Threat Markers */}
          <g>
            {markers.map((m) => {
              const coords = projection([m.lon, m.lat]);
              if (!coords) return null;
              const [cx, cy] = coords;
              const color = SEVERITY_COLOR[m.severity] ?? "#14B8A6";
              const isSelected = m.id === selected?.id;
              return (
                <g
                  key={m.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => {
                    setSelectedId(m.id);
                    onSelectRegion?.(m.region);
                  }}
                >
                  <circle
                    cx={cx}
                    cy={cy}
                    r={isSelected ? 14 : 9}
                    fill={color}
                    fillOpacity={0.22}
                  />
                  <circle
                    cx={cx}
                    cy={cy}
                    r={isSelected ? 6 : 4.5}
                    fill={color}
                    stroke="#FFFFFF"
                    strokeWidth={1.5}
                  />
                  {m.count > 0 && (
                    <text
                      x={cx}
                      y={cy - 10}
                      textAnchor="middle"
                      fontSize="11"
                      fontWeight="700"
                      fill={color}
                    >
                      {m.count}
                    </text>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Selected Region Footer */}
      {selected && (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "8px",
            padding: "10px 14px",
            borderRadius: "8px",
            border: "1px solid var(--border-subtle, #CBD5E1)",
            background: "var(--bg-surface, #FFFFFF)",
            fontSize: "13px",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <strong>{selected.region}</strong>
              <span style={{ marginLeft: "10px", opacity: 0.7 }}>
                {selected.count > 0
                  ? `${selected.count} correlated threat signal(s)`
                  : "No recent ingested signals mapped to this region yet."}
              </span>
            </div>
            <span style={{ fontFamily: "monospace", fontSize: "12px", opacity: 0.8 }}>
              {selected.count} signal(s)
            </span>
          </div>
          {selected.items && selected.items.length > 0 && onNavigate && (
            <ul className="revision-list">
              {selected.items.slice(0, 5).map((item, idx) => (
                <li key={item.id ?? idx} className="revision-item">
                  <div className="revision-top">
                    {item.source && <span className="tiny-pill tiny-pill-muted">{item.source}</span>}
                    {item.severity && <span className="tiny-pill">{item.severity.toUpperCase()}</span>}
                    <strong>{item.title}</strong>
                  </div>
                  {item.route && (
                    <button
                      type="button"
                      className="action-btn action-btn-secondary action-btn-compact"
                      onClick={() => onNavigate(item.route!.replace(/^#\/?/, ""))}
                    >
                      Inspect
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
};

export default ThreatWorldMap;
