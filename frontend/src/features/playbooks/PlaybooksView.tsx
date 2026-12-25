import { useCallback, useEffect, useState } from "react";
import { Activity, BookOpen, Play, Sparkles } from "lucide-react";
import { ArtifactBadge, CaseStatusBadge, IOCChip } from "../../components/ui/CtiBadges";
import type { AuthUser } from "../auth/types";
import { playbooksApi, type PlaybookItem, type PlaybookRunItem } from "./playbooksApi";

interface ViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

export function PlaybooksView({ csrfToken }: ViewProps) {
  const [items, setItems] = useState<PlaybookItem[]>([]);
  const [runs, setRuns] = useState<PlaybookRunItem[]>([]);
  const [target, setTarget] = useState("198.51.100.10");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [pbs, pbRuns] = await Promise.all([
        playbooksApi.list().catch(() => []),
        playbooksApi.runs().catch(() => []),
      ]);
      setItems(Array.isArray(pbs) ? pbs : []);
      setRuns(Array.isArray(pbRuns) ? pbRuns : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load playbooks.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <BookOpen className="h-5 w-5" />
          </div>
          <div>
            <h2 className="m-0 text-base font-semibold text-slate-100">Investigation Playbooks (M49)</h2>
            <p className="m-0 text-xs text-slate-400">Standardized triage SOPs and guided observable execution.</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void playbooksApi.seedPresets(csrfToken).then(load)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500"
        >
          <Sparkles className="h-3.5 w-3.5" /> Seed Presets
        </button>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
        <label className="text-xs font-medium text-slate-300">Active Target Observable:</label>
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="IP, domain, hash, or CVE"
          className="min-w-60 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-cyan-200 focus:border-sky-500 focus:outline-none"
        />
        <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-300">
          <Activity className="h-3.5 w-3.5 text-emerald-400" /> Runs: <strong>{runs.length}</strong>
        </span>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        {items.map((pb) => (
          <div key={pb.id} className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/75 p-4 transition hover:border-sky-500/40">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-ioc text-xs font-semibold text-sky-400">{pb.playbook_code}</span>
                <ArtifactBadge type={pb.artifact_type} />
              </div>
              <h3 className="m-0 text-sm font-semibold text-slate-100">{pb.title}</h3>
              {pb.goal && <p className="m-0 text-xs text-slate-400">{pb.goal}</p>}
            </div>
            <div className="flex items-center justify-end border-t border-slate-800/80 pt-3">
              <button
                type="button"
                onClick={() => void playbooksApi.startRun(pb.id, target, csrfToken).then(load)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
              >
                <Play className="h-3.5 w-3.5" /> Run on Target
              </button>
            </div>
          </div>
        ))}
      </div>

      {runs.length > 0 && (
        <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <h3 className="m-0 text-xs font-semibold uppercase tracking-wider text-slate-400">Recent Playbook Runs</h3>
          <div className="space-y-2">
            {runs.slice(0, 8).map((r) => (
              <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                <IOCChip value={r.target_value} />
                <CaseStatusBadge status={r.status} />
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
