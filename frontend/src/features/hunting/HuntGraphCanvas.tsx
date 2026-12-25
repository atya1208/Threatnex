import { useMemo, useRef, useState } from "react";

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
}

const NODE_STYLE: Record<string, { color: string; short: string }> = {
  ioc: { color: "#f97316", short: "IOC" },
  ip: { color: "#38bdf8", short: "IP" },
  ipv4: { color: "#38bdf8", short: "IP" },
  ipv6: { color: "#38bdf8", short: "IP" },
  domain: { color: "#a78bfa", short: "DOM" },
  url: { color: "#c084fc", short: "URL" },
  hash: { color: "#94a3b8", short: "HASH" },
  malware: { color: "#ef4444", short: "MAL" },
  threat_actor: { color: "#f43f5e", short: "APT" },
  actor: { color: "#f43f5e", short: "APT" },
  vulnerability: { color: "#eab308", short: "CVE" },
  cve: { color: "#eab308", short: "CVE" },
  campaign: { color: "#14b8a6", short: "CMP" },
};

function getNodeMeta(nodeType: string): { color: string; short: string } {
  const key = nodeType.toLowerCase();
  return NODE_STYLE[key] ?? { color: "#14b8a6", short: key.slice(0, 3).toUpperCase() };
}

export function HuntGraphCanvas({
  nodes,
  edges,
  nodesTotal,
  truncated,
  selectedNodeId,
  onSelectNode,
}: HuntGraphCanvasProps) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [edgeFilter, setEdgeFilter] = useState("");
  const dragRef = useRef<{ x: number; y: number; startX: number; startY: number } | null>(null);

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

  // Deterministic radial layout centered at (360, 200)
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

  return (
    <div className="sub-card">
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

      <div
        className="table-scroll"
        style={{
          padding: "0.25rem",
          backgroundColor: "var(--bg-canvas)",
          backgroundImage: "radial-gradient(rgba(148,163,184,0.18) 1px, transparent 1px)",
          backgroundSize: "18px 18px",
          borderRadius: "var(--radius-md)",
          border: "1px solid var(--border-subtle)",
        }}
      >
        <svg
          viewBox="0 0 720 400"
          width="100%"
          height="320"
          role="img"
          aria-label="Threat hunt relationship graph"
          style={{ cursor: "grab", display: "block" }}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={handlePointerUp}
        >
          <defs>
            <marker id="tnx-arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748B" />
            </marker>
            <marker id="tnx-arrow-hyp" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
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
                    markerEnd={edge.is_hypothesis ? "url(#tnx-arrow-hyp)" : "url(#tnx-arrow)"}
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
                  {/* Circular entity-type icon badge */}
                  <circle
                    cx={pos.x}
                    cy={pos.y - 6}
                    r={selected ? 22 : 19}
                    fill="rgba(15, 23, 42, 0.92)"
                    stroke={selected ? "var(--accent)" : meta.color}
                    strokeWidth={selected ? 2.6 : 1.8}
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
                  {/* Degree count badge */}
                  {degree > 0 && (
                    <g>
                      <circle cx={pos.x + 16} cy={pos.y - 20} r={8} fill="#0f172a" stroke={meta.color} strokeWidth={1.1} />
                      <text x={pos.x + 16} y={pos.y - 17} fontSize={8} fontWeight={700} textAnchor="middle" fill="#e2e8f0">
                        {degree}
                      </text>
                    </g>
                  )}
                  {/* Crisp dark pill label */}
                  <rect
                    x={pos.x - 58}
                    y={pos.y + 16}
                    width={116}
                    height={19}
                    rx={9}
                    fill="rgba(7, 11, 18, 0.88)"
                    stroke={selected ? "var(--accent)" : "rgba(148,163,184,0.22)"}
                    strokeWidth={0.9}
                  />
                  <text
                    x={pos.x}
                    y={pos.y + 29}
                    fontSize={9.5}
                    textAnchor="middle"
                    fill="var(--text-primary)"
                  >
                    {node.label.slice(0, 18)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {/* Keyboard-accessible node selection fallback */}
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
      <div className="revision-meta">
        Legend: Solid line = source-backed · Dashed amber line = analyst hypothesis
      </div>
    </div>
  );
}
