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
  onRemoveNode?: (nodeId: string) => void;
}

const NODE_STYLE: Record<string, { color: string; bg: string; short: string }> = {
  ioc: { color: "#38bdf8", bg: "#0c2238", short: "IOC" },
  ip: { color: "#38bdf8", bg: "#0c2238", short: "IP" },
  ipv4: { color: "#38bdf8", bg: "#0c2238", short: "IP" },
  ipv6: { color: "#38bdf8", bg: "#0c2238", short: "IP" },
  domain: { color: "#a78bfa", bg: "#1e1638", short: "DOM" },
  url: { color: "#22c55e", bg: "#0b2918", short: "URL" },
  hash: { color: "#f59e0b", bg: "#2b1d07", short: "HASH" },
  malware: { color: "#ef4444", bg: "#2f1114", short: "MAL" },
  threat_actor: { color: "#c084fc", bg: "#241338", short: "APT" },
  actor: { color: "#c084fc", bg: "#241338", short: "APT" },
  vulnerability: { color: "#fb923c", bg: "#2d180a", short: "CVE" },
  cve: { color: "#fb923c", bg: "#2d180a", short: "CVE" },
  advisory: { color: "#fb923c", bg: "#2d180a", short: "ADV" },
  campaign: { color: "#2dd4bf", bg: "#0b2624", short: "CMP" },
  hunt_case: { color: "#2dd4bf", bg: "#0b2624", short: "HUNT" },
};

function getNodeMeta(nodeType: string): { color: string; bg: string; short: string } {
  const key = nodeType.toLowerCase();
  return NODE_STYLE[key] ?? { color: "#38bdf8", bg: "#0c2238", short: key.slice(0, 3).toUpperCase() };
}

export function HuntGraphCanvas({
  nodes,
  edges,
  nodesTotal,
  truncated,
  selectedNodeId,
  onSelectNode,
  onSeedFirstNode,
  onRemoveNode,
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

  const { positions, viewBox } = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const margin = 100;
    const gapX = 280;
    const gapY = 180;
    if (nodes.length === 0) {
      return { positions: map, viewBox: "0 0 720 340" };
    }
    if (nodes.length === 1) {
      map.set(nodes[0].id, { x: 360, y: 170 });
      return { positions: map, viewBox: "0 0 720 340" };
    }
    const cols = nodes.length <= 4 ? nodes.length : Math.min(4, Math.ceil(Math.sqrt(nodes.length * 1.4)));
    const rows = Math.ceil(nodes.length / cols);
    nodes.forEach((n, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      map.set(n.id, {
        x: margin + col * gapX,
        y: margin + row * gapY,
      });
    });
    const width = Math.max(720, margin * 2 + (cols - 1) * gapX);
    const height = Math.max(340, margin * 2 + (rows - 1) * gapY + 40);
    return { positions: map, viewBox: `0 0 ${width} ${height}` };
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

  const isLightTheme =
    typeof document !== "undefined" && document.documentElement.getAttribute("data-theme") === "light";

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
        {!isFull && (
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
        )}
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
            padding: "0.35rem",
            backgroundColor: isLightTheme ? "#ffffff" : "#060d1a",
            backgroundImage: isLightTheme
              ? "radial-gradient(rgba(100, 116, 139, 0.18) 1.1px, transparent 1.1px)"
              : "radial-gradient(rgba(148, 163, 184, 0.14) 1.1px, transparent 1.1px)",
            backgroundSize: "22px 22px",
            borderRadius: "var(--radius-md)",
            border: isLightTheme ? "1px solid #cbd5e1" : "1px solid rgba(148, 163, 184, 0.2)",
            flex: isFull ? 1 : undefined,
            height: isFull ? "calc(100vh - 150px)" : undefined,
            minHeight: isFull ? "520px" : undefined,
            width: "100%",
          }}
        >
          <svg
            viewBox={viewBox}
            width="100%"
            height={isFull ? "100%" : "420"}
            role="img"
            aria-label="Threat hunt relationship graph"
            style={{ cursor: "grab", display: "block", minHeight: isFull ? "520px" : "360px", width: "100%" }}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerLeave={handlePointerUp}
          >
            <defs>
              <filter id={isFull ? "tnx-node-glow-full" : "tnx-node-glow"} x="-40%" y="-40%" width="180%" height="180%">
                <feGaussianBlur stdDeviation="3.2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <marker
                id={isFull ? "tnx-arrow-full" : "tnx-arrow"}
                viewBox="0 0 10 10"
                refX="28"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#94a3b8" />
              </marker>
              <marker
                id={isFull ? "tnx-arrow-hyp-full" : "tnx-arrow-hyp"}
                viewBox="0 0 10 10"
                refX="28"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="#f59e0b" />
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
                    <rect
                      x={mx - Math.max(44, edge.relation_type.length * 3.4 + 10)}
                      y={my - 23}
                      width={Math.max(88, edge.relation_type.length * 6.8 + 20)}
                      height={18}
                      rx={9}
                      fill="#0f172a"
                      stroke={edge.is_hypothesis ? "#f59e0b" : "#475569"}
                      strokeWidth={0.9}
                    />
                    <text
                      x={mx}
                      y={my - 10}
                      fontSize={10.5}
                      fontWeight={600}
                      textAnchor="middle"
                      fill={edge.is_hypothesis ? "#fbbf24" : "#cbd5e1"}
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
                      r={selected ? 28 : 26}
                      fill={isLightTheme ? "#ffffff" : meta.bg}
                      stroke={selected ? "#ecfeff" : meta.color}
                      strokeWidth={selected ? 3.2 : 2.5}
                      filter={isFull ? "url(#tnx-node-glow-full)" : "url(#tnx-node-glow)"}
                    />
                    <text
                      x={pos.x}
                      y={pos.y - 1}
                      fontSize={10.5}
                      fontWeight={800}
                      textAnchor="middle"
                      fill={meta.color}
                    >
                      {meta.short}
                    </text>
                    {degree > 0 && (
                      <g>
                        <circle
                          cx={pos.x + 21}
                          cy={pos.y - 24}
                          r={9}
                          fill={meta.color}
                          stroke="#0f172a"
                          strokeWidth={1.6}
                        />
                        <text
                          x={pos.x + 21}
                          y={pos.y - 20.5}
                          fontSize={8.5}
                          fontWeight={700}
                          textAnchor="middle"
                          fill="#0f172a"
                        >
                          {degree}
                        </text>
                      </g>
                    )}
                    <rect
                      x={pos.x - 68}
                      y={pos.y + 27}
                      width={136}
                      height={22}
                      rx={11}
                      fill="#0f172a"
                      stroke={selected ? meta.color : "rgba(148, 163, 184, 0.35)"}
                      strokeWidth={selected ? 1.6 : 1}
                    />
                    <text
                      x={pos.x}
                      y={pos.y + 42}
                      fontSize={11.5}
                      fontWeight={600}
                      textAnchor="middle"
                      fill="#f8fafc"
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
        <div className="flag-row" aria-label="Graph nodes list" style={{ alignItems: "center" }}>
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
          {selectedNodeId && onRemoveNode && (
            <button
              type="button"
              className="action-btn action-btn-compact"
              style={{
                marginLeft: "auto",
                background: "transparent",
                color: "#f87171",
                border: "1px solid rgba(239, 68, 68, 0.55)",
              }}
              onClick={() => onRemoveNode(selectedNodeId)}
            >
              Remove Node
            </button>
          )}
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
          zIndex: 90,
          opacity: 1,
          display: "flex",
          flexDirection: "column",
          background: isLight ? "#f1f5f9" : "#0b1220",
          color: isLight ? "#0f172a" : "#f8fafc",
        }}
      >
        <div
          style={{
            position: "relative",
            zIndex: 95,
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
