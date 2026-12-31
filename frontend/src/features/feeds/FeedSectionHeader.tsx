export type FeedTabId = "global-feed" | "india-feed" | "certin";

export interface IndiaRelevanceTag {
  label: "India targeted" | "India source" | "India advisory" | "Regional relevance";
  tone: string;
}

export function getIndiaRelevanceTag(item: {
  title?: string | null;
  source_name_snapshot?: string | null;
  region?: string | null;
  category?: string | null;
}): IndiaRelevanceTag {
  const title = (item.title || "").toLowerCase();
  const source = (item.source_name_snapshot || "").toLowerCase();
  const region = (item.region || "").toLowerCase();
  const cat = (item.category || "").toLowerCase();

  if (cat.includes("cert") || /(cert-in|ciad-|civn-|nciipc|rbi|sebi)/.test(`${source} ${title}`)) {
    return { label: "India advisory", tone: "bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/40" };
  }
  if (/(india|indian|bharat|meity|npci|uidai|drdo|isro|nic\.in)/.test(title)) {
    return { label: "India targeted", tone: "bg-amber-500/20 text-amber-200 ring-1 ring-amber-500/40" };
  }
  if (region === "india" || /(india|cert-in|nciipc|meity)/.test(source)) {
    return { label: "India source", tone: "bg-sky-500/20 text-sky-200 ring-1 ring-sky-500/40" };
  }
  return { label: "Regional relevance", tone: "bg-teal-500/20 text-teal-200 ring-1 ring-teal-500/40" };
}

export function FeedSectionHeader({
  activeTab,
  title,
  purpose,
}: {
  activeTab: FeedTabId;
  title: string;
  purpose: string;
}) {
  const tabs: Array<{ id: FeedTabId; label: string; desc: string }> = [
    { id: "global-feed", label: "Global Feed", desc: "International CTI" },
    { id: "india-feed", label: "India Feed", desc: "India-focused & regional" },
    { id: "certin", label: "Advisories", desc: "Official CERT-In & guidance" },
  ];

  const switchTab = (id: FeedTabId) => {
    if (id !== activeTab) {
      window.location.hash = `#/${id}`;
    }
  };

  return (
    <div className="mb-4 flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-900 px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
      <div>
        <h1 className="text-base font-bold tracking-tight text-white">{title}</h1>
        <p className="text-xs text-slate-400">{purpose}</p>
      </div>
      <div className="inline-flex flex-wrap items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950 p-1">
        {tabs.map((t) => {
          const active = t.id === activeTab;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => switchTab(t.id)}
              title={t.desc}
              className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                active
                  ? "bg-sky-500 text-slate-950"
                  : "text-slate-300 hover:bg-slate-800 hover:text-white"
              }`}
            >
              {t.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
