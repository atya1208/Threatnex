import { useState } from "react";
import { Check, Copy } from "lucide-react";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-300 border-red-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  info: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
};

export function SeverityBadge({ level }: { level?: string | null }) {
  const key = (level ?? "info").toLowerCase();
  const cls = SEVERITY_STYLES[key] ?? SEVERITY_STYLES.info;
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${cls}`}>
      {key}
    </span>
  );
}

export function ArtifactBadge({ type }: { type?: string | null }) {
  return (
    <span className="inline-flex items-center rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-mono-ioc text-[11px] uppercase text-sky-300">
      {type ?? "artifact"}
    </span>
  );
}

export function SourceTag({ name }: { name: string }) {
  return (
    <span className="inline-flex items-center rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] text-slate-300">
      {name}
    </span>
  );
}

export function CaseStatusBadge({ status }: { status?: string | null }) {
  const s = (status ?? "open").toLowerCase();
  const cls =
    s === "fulfilled" || s === "closed" || s === "completed" || s === "signed_off"
      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
      : s === "in_progress" || s === "running" || s === "active"
        ? "border-blue-500/40 bg-blue-500/15 text-blue-300"
        : "border-slate-600 bg-slate-800/70 text-slate-300";
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${cls}`}>
      {s.replace(/_/g, " ")}
    </span>
  );
}

export function IOCChip({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // Clipboard may be blocked in non-HTTPS contexts
    }
  }

  return (
    <button
      type="button"
      onClick={() => void copy()}
      title="Click to copy observable"
      className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900/90 px-2 py-0.5 font-mono-ioc text-xs text-cyan-200 transition hover:border-cyan-500/50 hover:bg-slate-800"
    >
      <span>{value}</span>
      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3 opacity-60" />}
    </button>
  );
}
