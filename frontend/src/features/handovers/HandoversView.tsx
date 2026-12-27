import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, ClipboardCheck, Send } from "lucide-react";
import { CaseStatusBadge } from "../../components/ui/CtiBadges";
import type { AuthUser } from "../auth/types";
import { handoversApi, type HandoverItem } from "./handoversApi";

interface ViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

export function HandoversView({ currentUser, csrfToken }: ViewProps) {
  const canMutate = currentUser?.role === "analyst" || currentUser?.role === "admin";
  const [items, setItems] = useState<HandoverItem[]>([]);
  const [code, setCode] = useState("");
  const [shiftLabel, setShiftLabel] = useState("Night Shift");
  const [summary, setSummary] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const list = await handoversApi.list();
      setItems(Array.isArray(list) ? list : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load handovers.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!code.trim() || !summary.trim()) return;
    try {
      await handoversApi.create(
        { handover_code: code.trim(), shift_label: shiftLabel.trim(), summary: summary.trim() },
        csrfToken
      );
      setCode("");
      setSummary("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed.");
    }
  }

  return (
    <section className="space-y-5">
      <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
          <ClipboardCheck className="h-5 w-5" />
        </div>
        <div>
          <h2 className="m-0 text-base font-semibold text-slate-100">Shift Handover & Sitrep Log (M51)</h2>
          <p className="m-0 text-xs text-slate-400">Operational continuity notes with formal incoming-analyst sign-off.</p>
        </div>
        {canMutate && (
          <button
            type="button"
            onClick={() => {
              setError(null);
              setNotice(null);
              void handoversApi
                .carryover({}, csrfToken)
                .then(async (created) => {
                  setNotice(`Carried over into draft ${created.handover_code}.`);
                  await load();
                })
                .catch((err: unknown) => {
                  setError(err instanceof Error ? err.message : "Carryover failed.");
                });
            }}
            className="ml-auto inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
          >
            Carry Over from Last Shift
          </button>
        )}
      </div>

      {error && <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}
      {notice && <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">{notice}</div>}

      {canMutate && (
      <form onSubmit={handleCreate} className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
        <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="SITREP-01" className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
        <input value={shiftLabel} onChange={(e) => setShiftLabel(e.target.value)} placeholder="Shift label" className="w-36 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100" />
        <input value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="Key threats, open hunts, and pending escalations..." className="min-w-60 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100" />
        <button type="submit" className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500">
          <Send className="h-3.5 w-3.5" /> Log Sitrep
        </button>
      </form>
      )}

      <div className="grid gap-4">
        {items.length === 0 ? (
          <div className="sub-card">
            <p className="muted-line" style={{ textAlign: "center" }}>
              No shift handovers recorded yet.
            </p>
          </div>
        ) : (
          (() => {
            const pendingItems = items.filter((h) => !h.signed_off_at);
            const completedItems = items.filter((h) => Boolean(h.signed_off_at));
            const renderCard = (h: HandoverItem) => (
              <div key={h.id} className="sub-card" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "0.75rem" }}>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="mono-strong">{h.handover_code}</span>
                    <span className="tiny-pill tiny-pill-muted">{h.shift_label}</span>
                    <CaseStatusBadge status={h.signed_off_at ? "signed_off" : "open"} />
                    {h.carried_over_from_id && (
                      <span className="tiny-pill">Carried over from previous shift</span>
                    )}
                  </div>
                  {h.geo_tier_summary && Object.keys(h.geo_tier_summary).length > 0 && (
                    <div className="flex flex-wrap gap-1.5 text-[11px]">
                      <span className="tiny-pill">India Priority: {h.geo_tier_summary.P1_INDIA ?? 0}</span>
                      <span className="tiny-pill tiny-pill-muted">Regional: {h.geo_tier_summary.P2_NEIGHBOURS ?? 0}</span>
                      <span className="tiny-pill tiny-pill-muted">Global: {h.geo_tier_summary.P3_GLOBAL ?? 0}</span>
                      {(h.geo_tier_summary.stale_hit_count ?? 0) > 0 && (
                        <span className="tiny-pill">Stale: {h.geo_tier_summary.stale_hit_count}</span>
                      )}
                      {(h.geo_tier_summary.escalated_hit_count ?? 0) > 0 && (
                        <span className="tiny-pill">Escalated: {h.geo_tier_summary.escalated_hit_count}</span>
                      )}
                    </div>
                  )}
                  <p className="m-0 text-sm">{h.summary}</p>
                  {h.signed_off_at && (
                    <p className="revision-meta">
                      Signed off and immutable — create a carryover draft for follow-on updates.
                    </p>
                  )}
                </div>
                {canMutate && !h.signed_off_at && (
                  <button
                    type="button"
                    onClick={() => void handoversApi.signOff(h.id, csrfToken).then(load)}
                    className="action-btn action-btn-compact"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Sign Off
                  </button>
                )}
              </div>
            );
            return (
              <>
                {pendingItems.length > 0 && (
                  <div className="space-y-2" aria-label="Pending Actions">
                    <h3 className="sub-card-title">Pending Actions ({pendingItems.length})</h3>
                    {pendingItems.map(renderCard)}
                  </div>
                )}
                {completedItems.length > 0 && (
                  <div className="space-y-2" aria-label="Completed Handovers">
                    <h3 className="sub-card-title">Completed ({completedItems.length})</h3>
                    {completedItems.map(renderCard)}
                  </div>
                )}
              </>
            );
          })()
        )}
      </div>
    </section>
  );
}
