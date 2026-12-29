import { Activity, Crosshair, Database, Radio, ShieldAlert, Sparkles } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

interface HeroKpis {
  total_sources: number;
  enabled_sources: number;
  failing_sources: number;
  stale_sources: number;
  total_intel_items: number;
  processed_intel_items: number;
  total_certin_advisories: number;
  total_iocs: number;
  high_critical_iocs: number;
  kev_vulnerabilities: number;
  active_hunt_cases: number;
  open_tasks: number;
}

interface DashboardHeroChartsProps {
  kpis: HeroKpis;
  onNavigate?: (route: string) => void;
}

export function DashboardHeroCharts({ kpis, onNavigate }: DashboardHeroChartsProps) {
  const healthySources = Math.max(0, kpis.enabled_sources - kpis.failing_sources);

  const sourceChartData = [
    { name: "Healthy", value: healthySources, color: "#10b981" },
    { name: "Failing", value: kpis.failing_sources, color: "#ef4444" },
    { name: "Stale", value: kpis.stale_sources, color: "#f59e0b" },
  ];

  const pipelineChartData = [
    { name: "Intel", value: kpis.total_intel_items, color: "#38bdf8" },
    { name: "Processed", value: kpis.processed_intel_items, color: "#818cf8" },
    { name: "IOCs", value: kpis.total_iocs, color: "#f59e0b" },
    { name: "CERT-In", value: kpis.total_certin_advisories, color: "#f43f5e" },
    { name: "Hunts", value: kpis.active_hunt_cases, color: "#2dd4bf" },
  ];

  return (
    <div className="mb-6 space-y-4">
      {kpis.total_sources === 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/35 bg-sky-500/10 p-4">
          <div className="flex items-center gap-3">
            <Sparkles className="h-5 w-5 text-sky-400" />
            <div>
              <p className="m-0 text-sm font-semibold text-slate-100">Fresh Workspace Detected</p>
              <p className="m-0 text-xs text-slate-300">
                Seed the 62 curated OSINT feeds and investigation playbooks to populate live intelligence.
              </p>
            </div>
          </div>
          {onNavigate && (
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => onNavigate("sources")}
                className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
              >
                Open Intel Sources
              </button>
              <button
                type="button"
                onClick={() => onNavigate("playbooks")}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500"
              >
                Open Playbooks
              </button>
            </div>
          )}
        </div>
      )}

      {/* 4 Hero KPI Cards */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-emerald-400 to-cyan-400" />
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>ACTIVE SOURCES</span>
            <Radio className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono-ioc text-2xl font-bold text-slate-50">{kpis.enabled_sources}</span>
            <span className="text-xs text-slate-400">/ {kpis.total_sources} total</span>
          </div>
          <p className="mt-1 mb-0 text-[11px] text-slate-400">
            {kpis.failing_sources > 0 ? (
              <span className="text-red-400">{kpis.failing_sources} failing feeds need review</span>
            ) : (
              <span className="text-emerald-400">All enabled feeds healthy</span>
            )}
          </p>
        </div>

        <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-sky-400 to-indigo-400" />
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>INGESTED INTEL</span>
            <Database className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono-ioc text-2xl font-bold text-slate-50">{kpis.total_intel_items}</span>
            <span className="text-xs text-slate-400">items</span>
          </div>
          <p className="mt-1 mb-0 text-[11px] text-slate-400">
            <span className="font-mono-ioc text-sky-300">{kpis.processed_intel_items}</span> normalized &amp; indexed
          </p>
        </div>

        <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-amber-400 to-red-500" />
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>HIGH / CRIT IOCS</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono-ioc text-2xl font-bold text-slate-50">{kpis.high_critical_iocs}</span>
            <span className="text-xs text-slate-400">/ {kpis.total_iocs} total</span>
          </div>
          <p className="mt-1 mb-0 text-[11px] text-slate-400">
            KEV CVEs tracked: <span className="font-mono-ioc text-amber-300">{kpis.kev_vulnerabilities}</span>
          </p>
        </div>

        <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="absolute inset-x-0 top-0 h-0.5 bg-gradient-to-r from-teal-400 to-emerald-400" />
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>ACTIVE HUNTS</span>
            <Crosshair className="h-4 w-4 text-teal-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono-ioc text-2xl font-bold text-slate-50">{kpis.active_hunt_cases}</span>
            <span className="text-xs text-slate-400">open cases</span>
          </div>
          <p className="mt-1 mb-0 text-[11px] text-slate-400">
            Workspace tasks open: <span className="font-mono-ioc text-teal-300">{kpis.open_tasks}</span>
          </p>
        </div>
      </div>

      {/* 2 Live Recharts Panels */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="m-0 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Activity className="h-3.5 w-3.5 text-emerald-400" /> Feed Source Health
            </h3>
            <span className="font-mono-ioc text-[11px] text-slate-400">Live Feed</span>
          </div>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={200} minHeight={170}>
              <BarChart data={sourceChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  cursor={{ fill: "rgba(148, 163, 184, 0.08)" }}
                  contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", borderRadius: 8, fontSize: 12 }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={48}>
                  {sourceChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="m-0 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Database className="h-3.5 w-3.5 text-sky-400" /> Intelligence Pipeline Volume
            </h3>
            <span className="font-mono-ioc text-[11px] text-slate-400">Live Telemetry</span>
          </div>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={200} minHeight={170}>
              <BarChart data={pipelineChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  cursor={{ fill: "rgba(148, 163, 184, 0.08)" }}
                  contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", borderRadius: 8, fontSize: 12 }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={42}>
                  {pipelineChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
