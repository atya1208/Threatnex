import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Target, Trash2 } from "lucide-react";
import { CaseStatusBadge, SeverityBadge } from "../../components/ui/CtiBadges";
import type { AuthUser } from "../auth/types";
import { requirementsApi, type RequirementItem, type RequirementSummary } from "./requirementsApi";

interface ViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

export function RequirementsView({ currentUser, csrfToken }: ViewProps) {
  const canMutate = currentUser?.role === "analyst" || currentUser?.role === "admin";
  const [items, setItems] = useState<RequirementItem[]>([]);
  const [summary, setSummary] = useState<RequirementSummary | null>(null);
  const [code, setCode] = useState("");
  const [title, setTitle] = useState("");
  const [priority, setPriority] = useState("high");
  const [geoTier, setGeoTier] = useState<"P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL">("P1_INDIA");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [sum, listRes] = await Promise.all([
        requirementsApi.summary().catch(() => null),
        requirementsApi.list(),
      ]);
      setSummary(sum);
      setItems(Array.isArray(listRes) ? listRes : listRes.items ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load requirements.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!code.trim() || !title.trim()) return;
    try {
      await requirementsApi.create(
        {
          code: code.trim(),
          title: title.trim(),
          requirement_type: "pir",
          priority,
          geo_tier: geoTier,
          status: "open",
        },
        csrfToken
      );
      setCode("");
      setTitle("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed.");
    }
  }

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/10 text-sky-400">
            <Target className="h-5 w-5" />
          </div>
          <div>
            <h2 className="m-0 text-base font-semibold text-slate-100">Intelligence Requirements — PIR / RFI (M48)</h2>
            <p className="m-0 text-xs text-slate-400">Track priority collection questions and stakeholder RFIs.</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {summary && (
            <div className="flex gap-2 text-xs">
              <span className="rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-slate-200">Total: <strong>{summary.total}</strong></span>
              <span className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-amber-300">Open: <strong>{summary.open}</strong></span>
              <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">Fulfilled: <strong>{summary.fulfilled}</strong></span>
            </div>
          )}
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

      {canMutate && (
      <form onSubmit={handleCreate} className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
        <input
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder="PIR-001"
          className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <input
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="Requirement title (e.g., Track SideWinder C2 infrastructure targeting defense)"
          className="min-w-64 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <select
          aria-label="Requirement geo tier"
          value={geoTier}
          onChange={(e) => setGeoTier(e.target.value as "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL")}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          <option value="P1_INDIA">P1 India</option>
          <option value="P2_NEIGHBOURS">P2 Neighbours</option>
          <option value="P3_GLOBAL">P3 Global</option>
        </select>
        <select
          value={priority}
          onChange={(e) => setPriority(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
        >
          <Plus className="h-3.5 w-3.5" /> Add PIR / RFI
        </button>
      </form>
      )}

      <div className="grid gap-2.5">
        {items.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center text-xs text-slate-400">
            No PIR/RFI entries yet. Add your first collection requirement above.
          </div>
        ) : (
          items.map((item) => (
            <div key={item.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3 transition hover:border-slate-700">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono-ioc text-xs font-semibold text-sky-300">{item.code}</span>
                <span className="text-sm font-medium text-slate-100">{item.title}</span>
                {item.geo_tier && (
                  <span className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                    {item.geo_tier}
                  </span>
                )}
                {item.linked_hunt_case_id && (
                  <span className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                    Hunt Linked
                  </span>
                )}
                {item.linked_report_id && (
                  <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                    Report Linked
                  </span>
                )}
                <SeverityBadge level={item.priority} />
                <CaseStatusBadge status={item.status} />
              </div>
              {canMutate && (
              <button
                type="button"
                onClick={() => void requirementsApi.remove(item.id, csrfToken).then(load)}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-300 hover:border-red-500/50 hover:text-red-300"
              >
                <Trash2 className="h-3.5 w-3.5" /> Delete
              </button>
              )}
            </div>
          ))
        )}
      </div>
    </section>
  );
}
