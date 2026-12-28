import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface GraphNode {
  id: string;
  node_type: string;
  label: string;
  defanged_value: string | null;
  epistemic_label: string;
  confidence: number;
}

export interface GraphEdge {
  id: string;
  source_node_id: string;
  target_node_id: string;
  relation_type: string;
  label: string | null;
  is_hypothesis: boolean;
  epistemic_label: string;
}

interface HuntGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  nodesTotal: number;
  truncated: boolean;
  selectedNodeId: string;
  onSelectNode: (nodeId: string) => void;
  onSeedFirstNode?: () => void;
}

const NODE_STYLE: Record<string, { color: string; bg: string; short: string }> = {
  ioc: { color: "#2563EB", bg: "#DBEAFE", short: "IOC" },
  ip: { color: "#2563EB", bg: "#DBEAFE", short: "IP" },
  ipv4: { color: "#2563EB", bg: "#DBEAFE", short: "IP" },
  ipv6: { color: "#2563EB", bg: "#DBEAFE", short: "IP" },
  domain: { color: "#2563EB", bg: "#DBEAFE", short: "DOM" },
  url: { color: "#2563EB", bg: "#DBEAFE", short: "URL" },
  hash: { color: "#DC2626", bg: "#FEE2E2", short: "HASH" },
  malware: { color: "#DC2626", bg: "#FEE2E2", short: "MAL" },
  threat_actor: { color: "#7C3AED", bg: "#EDE9FE", short: "APT" },
  actor: { color: "#7C3AED", bg: "#EDE9FE", short: "APT" },
  vulnerability: { color: "#EA580C", bg: "#FFEDD5", short: "CVE" },
  cve: { color: "#EA580C", bg: "#FFEDD5", short: "CVE" },
  advisory: { color: "#EA580C", bg: "#FFEDD5", short: "ADV" },
  campaign: { color: "#0D9488", bg: "#CCFBF1", short: "CMP" },
  hunt_case: { color: "#0D9488", bg: "#CCFBF1", short: "HUNT" },
};

function getNodeMeta(nodeType: string): { color: string; bg: string; short: string } {
  const key = nodeType.toLowerCase();
  return NODE_STYLE[key] ?? { color: "#0D9488", bg: "#CCFBF1", short: key.slice(0, 3).toUpperCase() };
}

export function HuntGraphCanvas({
  nodes,
  edges,
  nodesTotal,
  truncated,
  selectedNodeId,
  onSelectNode,
  onSeedFirstNode,
}: HuntGraphCanvasProps) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [edgeFilter, setEdgeFilter] = useState("");
  const [fullscreen, setFullscreen] = useState(false);
  const dragRef = useRef<{ x: number; y: number; startX: number; startY: number } | null>(null);

  useEffect(() => {
    if (!fullscreen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setFullscreen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [fullscreen]);

  const relationTypes = useMemo(
    () => Array.from(new Set(edges.map((e) => e.relation_type))).sort(),
    [edges]
  );

  const visibleEdges = useMemo(
    () => (edgeFilter ? edges.filter((e) => e.relation_type === edgeFilter) : edges),
    [edges, edgeFilter]
  );

  const degreeByNode = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of visibleEdges) {
      map.set(e.source_node_id, (map.get(e.source_node_id) ?? 0) + 1);
      map.set(e.target_node_id, (map.get(e.target_node_id) ?? 0) + 1);
    }
    return map;
  }, [visibleEdges]);

  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (nodes.length === 1) {
      map.set(nodes[0].id, { x: 360, y: 200 });
      return map;
    }
    const cx = 360;
    const cy = 200;
    const rx = Math.min(280, 110 + nodes.length * 16);
    const ry = Math.min(155, 80 + nodes.length * 9);
    nodes.forEach((n, idx) => {
      if (idx === 0) {
        map.set(n.id, { x: cx, y: cy });
      } else {
        const angle = ((idx - 1) / Math.max(1, nodes.length - 1)) * Math.PI * 2 - Math.PI / 2;
        map.set(n.id, {
          x: cx + Math.cos(angle) * rx,
          y: cy + Math.sin(angle) * ry,
        });
      }
    });
    return map;
  }, [nodes]);

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if ((e.target as Element).closest("[data-node-id]")) return;
    dragRef.current = { x: e.clientX, y: e.clientY, startX: pan.x, startY: pan.y };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragRef.current) return;
    setPan({
      x: dragRef.current.startX + (e.clientX - dragRef.current.x),
      y: dragRef.current.startY + (e.clientY - dragRef.current.y),
    });
  };

  const handlePointerUp = () => {
    dragRef.current = null;
  };

  const renderGraphSurface = (isFull: boolean) => (
    <div className="sub-card" style={isFull ? { height: "100%", display: "flex", flexDirection: "column" } : undefined}>
      <div className="sub-card-header">
        <div>
          <h3 className="sub-card-title">Relationship Graph ({nodes.length} nodes)</h3>
          {truncated && (
            <span className="revision-meta">
              Showing {nodes.length} of {nodesTotal} nodes (progressive cap).
            </span>
          )}
        </div>
        <div className="action-row">
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={() => setZoom((z) => Math.min(2, Number((z + 0.2).toFixed(1))))}
            aria-label="Zoom in"
          >
            +
          </button>
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.2).toFixed(1))))}
            aria-label="Zoom out"
          >
            -
          </button>
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={() => {
              setZoom(1);
              setPan({ x: 0, y: 0 });
            }}
          >
            Reset
          </button>
          <button
            type="button"
            className="btn-neon btn-neon-cyan"
            style={{ padding: "0.32rem 0.68rem", fontSize: "0.75rem" }}
            onClick={() => setFullscreen((prev) => !prev)}
            aria-pressed={fullscreen}
          >
            {fullscreen ? "Exit Fullscreen" : "Fullscreen"}
          </button>
        </div>
      </div>

      {relationTypes.length > 0 && (
        <div className="flag-row" aria-label="Edge type filters">
          <button
            type="button"
            className={`tab-btn ${edgeFilter === "" ? "tab-btn-active" : ""}`}
            onClick={() => setEdgeFilter("")}
          >
            All ({edges.length})
          </button>
          {relationTypes.map((rt) => (
            <button
              key={rt}
              type="button"
              className={`tab-btn ${edgeFilter === rt ? "tab-btn-active" : ""}`}
              onClick={() => setEdgeFilter(rt)}
            >
              {rt}
            </button>
          ))}
        </div>
      )}

      {nodes.length === 0 ? (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: "0.75rem",
            minHeight: isFull ? "55vh" : "280px",
            borderRadius: "var(--radius-md)",
            border: "1px dashed rgba(148,163,184,0.3)",
            background: "rgba(15, 23, 42, 0.25)",
          }}
        >
          <p className="muted-line">No entities mapped in this hunt case yet.</p>
          {onSeedFirstNode && (
            <button type="button" className="btn-neon btn-neon-emerald" onClick={onSeedFirstNode}>
              + Seed First Node
            </button>
          )}
        </div>
      ) : (
        <div
          className="table-scroll hunt-graph-wrap"
          style={{
            padding: "0.25rem",
            backgroundColor: "#F8FAFC",
            backgroundImage: "radial-gradient(#CBD5E1 1.1px, transparent 1.1px)",
            backgroundSize: "20px 20px",
            borderRadius: "var(--radius-md)",
            border: "1px solid #CBD5E1",
            flex: isFull ? 1 : undefined,
          }}
        >
          <svg
            viewBox="0 0 720 400"
            width="100%"
            height={isFull ? "100%" : "420"}
            role="img"
            aria-label="Threat hunt relationship graph"
            style={{ cursor: "grab", display: "block", minHeight: isFull ? "55vh" : "360px" }}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerLeave={handlePointerUp}
          >
            <defs>
              <marker
                id={isFull ? "tnx-arrow-full" : "tnx-arrow"}
                viewBox="0 0 10 10"
                refX="10"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748B" />
              </marker>
              <marker
                id={isFull ? "tnx-arrow-hyp-full" : "tnx-arrow-hyp"}
                viewBox="0 0 10 10"
                refX="10"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#D97706" />
              </marker>
            </defs>
            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {visibleEdges.map((edge) => {
                const s = positions.get(edge.source_node_id);
                const t = positions.get(edge.target_node_id);
                if (!s || !t) return null;
                const mx = (s.x + t.x) / 2;
                const my = (s.y + t.y) / 2;
                const arrowId = edge.is_hypothesis
                  ? isFull
                    ? "url(#tnx-arrow-hyp-full)"
                    : "url(#tnx-arrow-hyp)"
                  : isFull
                    ? "url(#tnx-arrow-full)"
                    : "url(#tnx-arrow)";
                return (
                  <g key={edge.id} data-edge-hypothesis={edge.is_hypothesis ? "true" : "false"}>
                    <line
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke={edge.is_hypothesis ? "#D97706" : "#64748B"}
                      strokeWidth={1.6}
                      strokeDasharray={edge.is_hypothesis ? "6 4" : undefined}
                      markerEnd={arrowId}
                    />
                    <text
                      x={mx}
                      y={my - 5}
                      fontSize={9}
                      textAnchor="middle"
                      fill={edge.is_hypothesis ? "#FBBF24" : "#94A3B8"}
                    >
                      {edge.relation_type}
                    </text>
                  </g>
                );
              })}

              {nodes.map((node) => {
                const pos = positions.get(node.id) ?? { x: 360, y: 200 };
                const selected = node.id === selectedNodeId;
                const meta = getNodeMeta(node.node_type);
                const degree = degreeByNode.get(node.id) ?? 0;
                return (
                  <g
                    key={node.id}
                    data-node-id={node.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => onSelectNode(node.id)}
                  >
                    <circle
                      cx={pos.x}
                      cy={pos.y - 6}
                      r={selected ? 23 : 20}
                      fill={meta.bg}
                      stroke={selected ? "#0F172A" : meta.color}
                      strokeWidth={selected ? 3 : 2.4}
                    />
                    <text
                      x={pos.x}
                      y={pos.y - 2}
                      fontSize={9}
                      fontWeight={700}
                      textAnchor="middle"
                      fill={meta.color}
                    >
                      {meta.short}
                    </text>
                    {degree > 0 && (
                      <g>
                        <circle
                          cx={pos.x + 16}
                          cy={pos.y - 20}
                          r={8}
                          fill={meta.color}
                          stroke="#FFFFFF"
                          strokeWidth={1.3}
                        />
                        <text
                          x={pos.x + 16}
                          y={pos.y - 17}
                          fontSize={8}
                          fontWeight={700}
                          textAnchor="middle"
                          fill="#e2e8f0"
                        >
                          {degree}
                        </text>
                      </g>
                    )}
                    <rect
                      x={pos.x - 58}
                      y={pos.y + 16}
                      width={116}
                      height={19}
                      rx={9}
                      fill="#0F172A"
                      stroke={selected ? meta.color : "#334155"}
                      strokeWidth={selected ? 1.5 : 0.9}
                    />
                    <text
                      x={pos.x}
                      y={pos.y + 29}
                      fontSize={9.5}
                      fontWeight={600}
                      textAnchor="middle"
                      fill="#FFFFFF"
                    >
                      {node.label.slice(0, 18)}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>
      )}

      {nodes.length > 0 && (
        <div className="flag-row" aria-label="Graph nodes list">
          {nodes.map((n) => (
            <button
              key={n.id}
              type="button"
              className={`tab-btn ${n.id === selectedNodeId ? "tab-btn-active" : ""}`}
              onClick={() => onSelectNode(n.id)}
            >
              {n.node_type}: {n.label.slice(0, 22)}
            </button>
          ))}
        </div>
      )}

      <div className="revision-meta">
        Legend: Solid line = source-backed · Dashed amber line = analyst hypothesis
      </div>
    </div>
  );

  if (fullscreen && typeof document !== "undefined") {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    return createPortal(
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Fullscreen relationship graph"
        style={{
          position: "fixed",
          inset: 0,
          zIndex: 99999,
          opacity: 1,
          display: "flex",
          flexDirection: "column",
          background: isLight ? "#F8FAFC" : "#0B1220",
          color: isLight ? "#0F172A" : "#F8FAFC",
        }}
      >
        <div
          style={{
            position: "relative",
            zIndex: 100012,
            height: "56px",
            flexShrink: 0,
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "0 20px",
            borderBottom: isLight ? "1px solid #CBD5E1" : "1px solid #334155",
            background: isLight ? "#FFFFFF" : "#0F172A",
          }}
        >
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={() => setFullscreen(false)}
          >
            ← Exit Fullscreen
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
            >
              Zoom -
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => setZoom((z) => Math.min(2.5, Number((z + 0.15).toFixed(2))))}
            >
              Zoom +
            </button>
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
            >
              Reset View
            </button>
          </div>
        </div>
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column", padding: "12px" }}>
          {renderGraphSurface(true)}
        </div>
      </div>,
      document.body
    );
  }

  return renderGraphSurface(false);
}
