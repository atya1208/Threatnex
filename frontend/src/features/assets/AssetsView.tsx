import { useCallback, useEffect, useState } from "react";
import { Plus, Search, ShieldAlert, Trash2 } from "lucide-react";
import { ArtifactBadge, IOCChip, SeverityBadge } from "../../components/ui/CtiBadges";
import type { AuthUser } from "../auth/types";
import { assetsApi, type AssetItem, type WatchlistHitItem } from "./assetsApi";

interface ViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

export function AssetsView({ currentUser, csrfToken }: ViewProps) {
  const canMutate = currentUser?.role === "analyst" || currentUser?.role === "admin";
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [hits, setHits] = useState<WatchlistHitItem[]>([]);
  const [code, setCode] = useState("");
  const [value, setValue] = useState("");
  const [geoTier, setGeoTier] = useState<"P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL">("P1_INDIA");
  const [matchInput, setMatchInput] = useState("");
  const [matchHits, setMatchHits] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [list, hitList] = await Promise.all([
        assetsApi.list(),
        assetsApi.hits().catch(() => [] as WatchlistHitItem[]),
      ]);
      setAssets(Array.isArray(list) ? list : []);
      setHits(Array.isArray(hitList) ? hitList : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load assets.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!code.trim() || !value.trim()) return;
    try {
      await assetsApi.create(
        {
          asset_code: code.trim(),
          asset_type: "domain",
          value: value.trim(),
          criticality: "high",
          geo_tier: geoTier,
        },
        csrfToken
      );
      setCode("");
      setValue("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed.");
    }
  }

  async function handleMatch() {
    const values = matchInput.split(",").map((s) => s.trim()).filter(Boolean);
    if (!values.length) return;
    const res = await assetsApi.match(values, csrfToken);
    setMatchHits((res.matches ?? []).map((m) => `${m.asset_code}: ${m.matched_value}`));
  }

  return (
    <section className="space-y-5">
      <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-400">
          <ShieldAlert className="h-5 w-5" />
        </div>
        <div>
          <h2 className="m-0 text-base font-semibold text-slate-100">Asset & Crown-Jewel Watchlist (M50)</h2>
          <p className="m-0 text-xs text-slate-400">Monitor sensitive domains/IPs and test incoming observables for direct exposure.</p>
        </div>
      </div>

      {error && <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

      {canMutate && (
      <div className="grid gap-3 lg:grid-cols-2">
        <form onSubmit={handleAdd} className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
          <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="AST-01" className="w-28 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
          <input value={value} onChange={(e) => setValue(e.target.value)} placeholder="portal.example.gov.in" className="min-w-44 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
          <select
            aria-label="Asset geo tier"
            value={geoTier}
            onChange={(e) => setGeoTier(e.target.value as "P1_INDIA" | "P2_NEIGHBOURS" | "P3_GLOBAL")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-slate-100"
          >
            <option value="P1_INDIA">P1 India</option>
            <option value="P2_NEIGHBOURS">P2 Neighbours</option>
            <option value="P3_GLOBAL">P3 Global</option>
          </select>
          <button type="submit" className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500">
            <Plus className="h-3.5 w-3.5" /> Watch
          </button>
        </form>

        <div className="flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
          <input value={matchInput} onChange={(e) => setMatchInput(e.target.value)} placeholder="Comma-separated IOCs to test match" className="min-w-48 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono-ioc text-xs text-slate-100" />
          <button type="button" onClick={() => void handleMatch()} className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-500/25">
            <Search className="h-3.5 w-3.5" /> Test Match
          </button>
        </div>
      </div>
      )}

      {matchHits.length > 0 && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-200">
          <strong>Watchlist Hits:</strong> {matchHits.join(" · ")}
        </div>
      )}

      <div className="grid gap-2.5">
        {assets.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-6 text-center text-xs text-slate-400">
            No crown-jewel assets registered yet.
          </div>
        ) : (
          assets.map((a) => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono-ioc text-xs font-semibold text-amber-300">{a.asset_code}</span>
                <IOCChip value={a.value} />
                <ArtifactBadge type={a.asset_type} />
                {a.geo_tier && (
                  <span className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                    {a.geo_tier}
                  </span>
                )}
                <SeverityBadge level={a.criticality ?? "high"} />
              </div>
              {canMutate && (
              <button
                type="button"
                onClick={() => void assetsApi.remove(a.id, csrfToken).then(load)}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-300 hover:border-red-500/50 hover:text-red-300"
              >
                <Trash2 className="h-3.5 w-3.5" /> Remove
              </button>
              )}
            </div>
          ))
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <h3 className="m-0 mb-2 text-sm font-semibold text-slate-100">
          Recent Watchlist Hits ({hits.length})
        </h3>
        {hits.length === 0 ? (
          <p className="m-0 text-xs text-slate-400">No persisted watchlist hits yet.</p>
        ) : (
          <div className="grid gap-2">
            {hits.map((h) => (
              <div key={h.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <IOCChip value={h.matched_term} />
                  <span className="rounded border border-slate-700 px-1.5 py-0.5 text-slate-300">{h.source_type}</span>
                  <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-sky-300">{h.geo_tier}</span>
                </div>
                <CaseStatusBadgeLike status={h.triage_status} />
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

function CaseStatusBadgeLike({ status }: { status: string }) {
  return (
    <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-200">
      {status}
    </span>
  );
}
