import { useCallback, useEffect, useState } from "react";
import { IOCChip } from "../../components/ui/CtiBadges";
import { assetsApi, type TriageQueueSummary, type WatchlistHitItem } from "./assetsApi";

interface TriageQueuePanelProps {
  canMutate: boolean;
  csrfToken: string | null;
}

export function TriageQueuePanel({ canMutate, csrfToken }: TriageQueuePanelProps) {
  const [hits, setHits] = useState<WatchlistHitItem[]>([]);
  const [summary, setSummary] = useState<TriageQueueSummary | null>(null);
  const [geoFilter, setGeoFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [unassignedOnly, setUnassignedOnly] = useState(false);
  const [staleOnly, setStaleOnly] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadQueue = useCallback(async () => {
    const qs = new URLSearchParams();
    if (geoFilter) qs.set("geo_tier", geoFilter);
    if (statusFilter) qs.set("triage_status", statusFilter);
    if (unassignedOnly) qs.set("unassigned", "true");
    if (staleOnly) qs.set("stale_only", "true");

    try {
      const [hitList, sum] = await Promise.all([
        assetsApi.hits(qs.toString()),
        assetsApi.hitsSummary().catch(() => null),
      ]);
      setHits(Array.isArray(hitList) ? hitList : []);
      if (sum && typeof sum.total === "number") setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load triage queue.");
    }
  }, [geoFilter, statusFilter, unassignedOnly, staleOnly]);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  async function handleStatusChange(hitId: string, nextStatus: string) {
    setBusyId(hitId);
    setError(null);
    setNotice(null);
    try {
      await assetsApi.updateHit(hitId, { triage_status: nextStatus }, csrfToken);
      setNotice(`Updated hit status to ${nextStatus}.`);
      await loadQueue();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Status update failed.");
    } finally {
      setBusyId(null);
    }
  }

  async function handlePromote(hitId: string) {
    setBusyId(hitId);
    setError(null);
    setNotice(null);
    try {
      const res = await assetsApi.promoteHitToHunt(hitId, {}, csrfToken);
      setNotice(`Promoted to Hunt Case ${res.case_code} (${res.triage_status}).`);
      await loadQueue();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Promote to hunt failed.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4" aria-label="Unified Triage Queue">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="m-0 text-sm font-semibold text-slate-100">
          Unified Triage Queue ({hits.length})
        </h3>
        {summary && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            <span className="rounded border border-slate-700 px-2 py-0.5 text-slate-200">
              Total: <strong>{summary.total}</strong>
            </span>
            <span className="rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-red-300">
              Stale: <strong>{summary.stale_count}</strong>
            </span>
            <span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sky-300">
              P1 India: <strong>{summary.p1_india_count}</strong>
            </span>
            <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-amber-300">
              P2: <strong>{summary.p2_neighbours_count}</strong>
            </span>
            <span className="rounded border border-slate-700 px-2 py-0.5 text-slate-300">
              P3: <strong>{summary.p3_global_count}</strong>
            </span>
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
              Escalated: <strong>{summary.escalated_count}</strong>
            </span>
          </div>
        )}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
        <select
          aria-label="Filter geo tier"
          value={geoFilter}
          onChange={(e) => setGeoFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
        >
          <option value="">All Tiers</option>
          <option value="P1_INDIA">P1 India</option>
          <option value="P2_NEIGHBOURS">P2 Neighbours</option>
          <option value="P3_GLOBAL">P3 Global</option>
        </select>
        <select
          aria-label="Filter triage status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
        >
          <option value="">All Statuses</option>
          <option value="new">New</option>
          <option value="triaging">Triaging</option>
          <option value="escalated">Escalated</option>
          <option value="dismissed">Dismissed</option>
        </select>
        <label className="inline-flex items-center gap-1 text-slate-300">
          <input
            type="checkbox"
            checked={unassignedOnly}
            onChange={(e) => setUnassignedOnly(e.target.checked)}
          />
          Unassigned
        </label>
        <label className="inline-flex items-center gap-1 text-slate-300">
          <input
            type="checkbox"
            checked={staleOnly}
            onChange={(e) => setStaleOnly(e.target.checked)}
          />
          Stale Only
        </label>
      </div>

      {error && (
        <div role="alert" className="mb-2 rounded border border-red-500/40 bg-red-500/10 px-2.5 py-1.5 text-xs text-red-300">
          {error}
        </div>
      )}
      {notice && (
        <div role="status" className="mb-2 rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300">
          {notice}
        </div>
      )}

      {hits.length === 0 ? (
        <p className="m-0 text-xs text-slate-400">No watchlist hits match current filters.</p>
      ) : (
        <div className="grid gap-2">
          {hits.map((h) => (
            <div
              key={h.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2">
                <IOCChip value={h.matched_term} />
                <span className="rounded border border-slate-700 px-1.5 py-0.5 text-slate-300">
                  {h.source_type}
                </span>
                <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-sky-300">
                  {h.geo_tier}
                </span>
                <span className="rounded border border-slate-700 px-1.5 py-0.5 text-slate-300">
                  {typeof h.age_hours === "number" ? `${h.age_hours}h` : "0h"}
                  {h.sla_target_hours ? ` / ${h.sla_target_hours}h SLA` : ""}
                </span>
                {h.is_stale && (
                  <span className="rounded border border-red-500/50 bg-red-500/20 px-1.5 py-0.5 font-semibold text-red-200">
                    SLA breached
                  </span>
                )}
                {h.linked_hunt_case_id && (
                  <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-emerald-300">
                    Hunt Linked
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {canMutate ? (
                  <>
                    <select
                      aria-label={`Triage status for ${h.id}`}
                      value={h.triage_status}
                      disabled={busyId === h.id}
                      onChange={(e) => void handleStatusChange(h.id, e.target.value)}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    >
                      <option value="new">new</option>
                      <option value="triaging">triaging</option>
                      <option value="escalated">escalated</option>
                      <option value="dismissed">dismissed</option>
                    </select>
                    {!h.linked_hunt_case_id && (
                      <button
                        type="button"
                        disabled={busyId === h.id}
                        onClick={() => void handlePromote(h.id)}
                        className="rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 font-medium text-amber-200 hover:bg-amber-500/25"
                      >
                        Promote to Hunt
                      </button>
                    )}
                  </>
                ) : (
                  <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-200">
                    {h.triage_status}
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
