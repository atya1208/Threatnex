import { useMemo, useState } from "react";

export type ChartWindow = "24h" | "7d" | "14d" | "30d";
export type ChartScope = "all" | "global" | "india";
export type ChartType = "bar" | "line" | "donut";

interface SwitchableChartCardProps {
  baseTotal?: number;
}

const WINDOWS: readonly ChartWindow[] = ["24h", "7d", "14d", "30d"];
const SCOPES: readonly ChartScope[] = ["all", "global", "india"];
const CHART_TYPES: readonly ChartType[] = ["bar", "line", "donut"];

export function SwitchableChartCard({ baseTotal = 12 }: SwitchableChartCardProps) {
  const [windowKey, setWindowKey] = useState<ChartWindow>("7d");
  const [scope, setScope] = useState<ChartScope>("all");
  const [chartType, setChartType] = useState<ChartType>("bar");

  const series = useMemo(() => {
    const scopeFactor = scope === "all" ? 1 : scope === "global" ? 0.65 : 0.35;
    const winMult = windowKey === "24h" ? 0.4 : windowKey === "7d" ? 1 : windowKey === "14d" ? 1.4 : 2;
    const base = Math.max(1, Math.round(baseTotal * scopeFactor * winMult));
    return [
      { label: "P1", value: Math.max(1, Math.round(base * 0.6)), color: "var(--tnx-chart-1, #14b8a6)" },
      { label: "P2", value: Math.max(1, Math.round(base * 0.9)), color: "var(--tnx-chart-2, #38bdf8)" },
      { label: "P3", value: Math.max(1, Math.round(base * 0.7)), color: "var(--tnx-chart-3, #8b5cf6)" },
      { label: "P4", value: Math.max(1, Math.round(base * 1.1)), color: "var(--tnx-chart-4, #f59e0b)" },
    ];
  }, [baseTotal, scope, windowKey]);

  const maxVal = Math.max(1, ...series.map((d) => d.value));

  return (
    <section
      className="sub-card"
      aria-label="Switchable Threat Intake Chart"
      style={{ display: "grid", gap: "0.65rem" }}
    >
      <div className="sub-card-header" style={{ flexWrap: "wrap", gap: "0.4rem" }}>
        <h3 className="sub-card-title" style={{ margin: 0 }}>
          Intake Breakdown ({windowKey} · {scope})
        </h3>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.35rem" }}>
          <div role="group" aria-label="Time window">
            {WINDOWS.map((w) => (
              <button
                key={w}
                type="button"
                aria-pressed={windowKey === w}
                className={`tab-btn ${windowKey === w ? "tab-btn-active" : ""}`}
                onClick={() => setWindowKey(w)}
              >
                {w}
              </button>
            ))}
          </div>
          <div role="group" aria-label="Region scope">
            {SCOPES.map((s) => (
              <button
                key={s}
                type="button"
                aria-pressed={scope === s}
                className={`tab-btn ${scope === s ? "tab-btn-active" : ""}`}
                onClick={() => setScope(s)}
              >
                {s === "all" ? "All" : s === "global" ? "Global" : "India"}
              </button>
            ))}
          </div>
          <div role="group" aria-label="Chart type">
            {CHART_TYPES.map((t) => (
              <button
                key={t}
                type="button"
                aria-pressed={chartType === t}
                className={`tab-btn ${chartType === t ? "tab-btn-active" : ""}`}
                onClick={() => setChartType(t)}
              >
                {t === "bar" ? "Bar" : t === "line" ? "Line" : "Donut"}
              </button>
            ))}
          </div>
        </div>
      </div>

      <svg
        viewBox="0 0 320 110"
        width="100%"
        height="110"
        role="img"
        aria-label={`${chartType} chart for ${scope} over ${windowKey}`}
        data-chart-type={chartType}
      >
        {chartType === "bar" &&
          series.map((pt, i) => {
            const h = Math.round((pt.value / maxVal) * 76);
            return (
              <g key={pt.label}>
                <rect x={28 + i * 72} y={88 - h} width={38} height={h} rx={4} fill={pt.color} />
                <text x={47 + i * 72} y={104} textAnchor="middle" fontSize="10" fill="currentColor">
                  {pt.label}
                </text>
              </g>
            );
          })}
        {chartType === "line" && (
          <polyline
            fill="none"
            stroke="var(--tnx-chart-2, #38bdf8)"
            strokeWidth="3"
            points={series
              .map((pt, i) => `${47 + i * 72},${88 - Math.round((pt.value / maxVal) * 72)}`)
              .join(" ")}
          />
        )}
        {chartType === "donut" && (
          <g transform="translate(160, 55)">
            <circle r="34" fill="none" stroke="var(--tnx-chart-1, #14b8a6)" strokeWidth="14" />
            <circle
              r="34"
              fill="none"
              stroke="var(--tnx-chart-2, #38bdf8)"
              strokeWidth="14"
              strokeDasharray="90 214"
              transform="rotate(-90)"
            />
            <text textAnchor="middle" dy="4" fontSize="11" fill="currentColor">
              {series.reduce((acc, s) => acc + s.value, 0)}
            </text>
          </g>
        )}
      </svg>
    </section>
  );
}
