import { AnalystNotebook } from "../notes/AnalystNotebook";
import { useState } from "react";
import { getIndiaRelevanceTag } from "./FeedSectionHeader";

export interface FeedDrawerItem {
  id: string;
  title: string;
  summary?: string | null;
  source_name_snapshot?: string | null;
  canonical_url?: string | null;
  severity_hint?: string | null;
  region?: string | null;
  category?: string | null;
  threat_type?: string | null;
  published_at?: string | null;
  collected_at?: string | null;
  raw_categories?: string[];
  [key: string]: unknown;
}

export function FeedDetailDrawer({
  item,
  isIndiaMode,
  onClose,
}: {
  item: FeedDrawerItem | null;
  isIndiaMode: boolean;
  onClose: () => void;
}) {
  const [showRaw, setShowRaw] = useState(false);

  if (!item) return null;

  const sev = (item.severity_hint || "unknown").toLowerCase();
  const sevClass =
    sev === "critical"
      ? "bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/40"
      : sev === "high"
        ? "bg-amber-500/20 text-amber-200 ring-1 ring-amber-500/40"
        : sev === "medium"
          ? "bg-sky-500/20 text-sky-200 ring-1 ring-sky-500/40"
          : "bg-teal-500/15 text-teal-200 ring-1 ring-teal-500/35";

  const indiaRel = isIndiaMode ? getIndiaRelevanceTag(item) : null;

  const go = (route: string) => {
    window.location.hash = `#/${route}`;
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/65" onClick={onClose}>
      <aside
        className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-slate-900 text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 bg-slate-950 px-5 py-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${sevClass}`}>
                {sev}
              </span>
              {indiaRel && (
                <span className={`inline-flex rounded px-2 py-0.5 text-[10px] font-semibold ${indiaRel.tone}`}>
                  {indiaRel.label}
                </span>
              )}
              {item.source_name_snapshot && (
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-300">
                  {item.source_name_snapshot}
                </span>
              )}
            </div>
            <h2 className="text-sm font-bold leading-snug text-white">{item.title}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-300 hover:bg-slate-700 hover:text-white"
          >
            ✕
          </button>
        </div>

        {/* Body: Summary First -> Context Second -> Raw Last */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          <section className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5">
            <h3 className="text-[10px] font-semibold uppercase tracking-wider text-sky-400">Executive Summary</h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
              {item.summary || "No short summary provided by source. Open original advisory or pivot into Hunting Room for full context."}
            </p>
          </section>

          <section className="grid grid-cols-2 gap-2.5 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-2.5">
              <div className="text-[10px] uppercase text-slate-400">Category / Threat Type</div>
              <div className="mt-0.5 font-semibold text-slate-200">
                {item.category || "general"} · {item.threat_type || "general"}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-2.5">
              <div className="text-[10px] uppercase text-slate-400">Region / Published</div>
              <div className="mt-0.5 font-semibold text-slate-200">
                {(item.region || "global").toUpperCase()} · {item.published_at ? new Date(item.published_at).toLocaleDateString("en-IN") : "Recent"}
              </div>
            </div>
          </section>

          {/* Action Bar */}
          <section className="space-y-2">
            <h3 className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Analyst Actions</h3>
            <div className="flex flex-wrap gap-2">
              {item.canonical_url && (
                <a
                  href={item.canonical_url}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-bold text-slate-950 hover:bg-sky-400"
                >
                  Open Source ↗
                </a>
              )}
              <button
                type="button"
                onClick={() => go("hunting-room")}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-sky-400"
              >
                Open in Hunt
              </button>
              <button
                type="button"
                onClick={() => go("iocs")}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-sky-400"
              >
                Extract / View IOCs
              </button>
              <button
                type="button"
                onClick={() => go("reports")}
                className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:border-sky-400"
              >
                Open Report Draft
              </button>
            </div>
          </section>

          {/* Analyst Notebook & AI Assist */}
          <AnalystNotebook
            contextKey={`feed::${item.id}`}
            contextLabel={item.source_name_snapshot || "Feed Item"}
            evidenceText={`${item.title}\n\n${item.summary || ""}`}
            compact={true}
            onSendToReport={() => go("reports")}
          />

          {/* Raw Data Last (Collapsible) */}
          <section className="rounded-lg border border-slate-800 bg-slate-950/60">
            <button
              type="button"
              onClick={() => setShowRaw((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-2 text-left text-[11px] font-semibold text-slate-300 hover:text-white"
            >
              <span>Raw Metadata (JSON)</span>
              <span>{showRaw ? "Hide ▲" : "Show ▼"}</span>
            </button>
            {showRaw && (
              <pre className="max-h-60 overflow-auto border-t border-slate-800 p-3 text-[10px] leading-relaxed text-slate-300">
                {JSON.stringify(item, null, 2)}
              </pre>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}
