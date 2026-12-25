import { useCallback, useEffect, useState } from "react";
import { ArrowUpRight, Crosshair, Gavel, Plus } from "lucide-react";
import { ArtifactBadge, IOCChip } from "../../components/ui/CtiBadges";
import { huntingV2Api, type HuntQueueItem } from "./huntingV2Api";

interface PanelProps {
  csrfToken: string | null;
}

export function HuntingV2Panel({ csrfToken }: PanelProps) {
  const [queue, setQueue] = useState<HuntQueueItem[]>([]);
  const [code, setCode] = useState("");
  const [title, setTitle] = useState("");
  const [artifact, setArtifact] = useState("203.0.113.9");
  const [caseId, setCaseId] = useState("");
  const [verdict, setVerdict] = useState("malicious");
  const [rationale, setRationale] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const q = await huntingV2Api.queue();
      setQueue(Array.isArray(q) ? q : []);
    } catch {
      // Keep panel usable even if queue endpoint requires an active hunt session
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!code.trim() || !title.trim()) return;
    await huntingV2Api.addQueueItem(
      { queue_code: code.trim(), title: title.trim(), artifact_type: "ip", artifact_value: artifact.trim() },
      csrfToken
    );
    setCode("");
    setTitle("");
    await load();
  }

  async function handlePromote(id: string) {
    const res = await huntingV2Api.promoteQueueItem(id, csrfToken);
    if (res?.case_id) setCaseId(res.case_id);
    setStatusMsg("Promoted queue item to hunt case.");
    await load();
  }

  async function handleDecision() {
    if (!caseId.trim() || !rationale.trim()) return;
    await huntingV2Api.putDecision(caseId.trim(), verdict, rationale.trim(), csrfToken);
    setStatusMsg("Case decision saved.");
  }

  return (
    <section className="mt-6 space-y-4 rounded-xl border border-slate-800 bg-slate-900/75 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <Crosshair className="h-4 w-4 text-sky-400" />
          <h3 className="m-0 text-sm font-semibold text-slate-100">Hunting Room v2 — Queue & Case Verdict (P3.5)</h3>
        </div>
        {statusMsg && <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs text-emerald-300">{statusMsg}</span>}
      </div>

      <form onSubmit={handleAdd} className="flex flex-wrap gap-2">
        <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="HQ-01" className="w-28 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
        <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Hunt lead title" className="min-w-48 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100" />
        <input value={artifact} onChange={(e) => setArtifact(e.target.value)} placeholder="IP / domain" className="w-44 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-cyan-200" />
        <button type="submit" className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500">
          <Plus className="h-3.5 w-3.5" /> Queue Lead
        </button>
      </form>

      <div className="space-y-2">
        {queue.map((item) => (
          <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono-ioc font-semibold text-sky-300">{item.queue_code}</span>
              <span className="text-slate-200">{item.title}</span>
              <ArtifactBadge type={item.artifact_type} />
              <IOCChip value={item.artifact_value} />
            </div>
            <button
              type="button"
              onClick={() => void handlePromote(item.id)}
              className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-xs text-sky-200 hover:bg-sky-500/25"
            >
              Promote <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2 border-t border-slate-800 pt-3">
        <input value={caseId} onChange={(e) => setCaseId(e.target.value)} placeholder="Case UUID for decision" className="min-w-52 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
        <select value={verdict} onChange={(e) => setVerdict(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100">
          <option value="malicious">Malicious</option>
          <option value="suspicious">Suspicious</option>
          <option value="benign">Benign</option>
        </select>
        <input value={rationale} onChange={(e) => setRationale(e.target.value)} placeholder="Analyst verdict rationale" className="min-w-52 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100" />
        <button
          type="button"
          onClick={() => void handleDecision()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
        >
          <Gavel className="h-3.5 w-3.5" /> Save Verdict
        </button>
      </div>
    </section>
  );
}
