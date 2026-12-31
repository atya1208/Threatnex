import { useEffect, useState } from "react";

export interface AnalystNoteEntry {
  id: string;
  contextKey: string;
  title: string;
  body: string;
  tags: string[];
  updatedAt: string;
}

export interface AnalystNotebookProps {
  contextKey: string;
  contextLabel?: string;
  evidenceText?: string;
  compact?: boolean;
  onSendToReport?: (note: AnalystNoteEntry) => void;
}

const STORAGE_PREFIX = "threatnex.analyst.notes.v1::";

function loadNotes(contextKey: string): AnalystNoteEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_PREFIX + contextKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveNotes(contextKey: string, notes: AnalystNoteEntry[]) {
  try {
    localStorage.setItem(STORAGE_PREFIX + contextKey, JSON.stringify(notes));
  } catch {
    // Ignore storage quota errors
  }
}

export function AnalystNotebook({
  contextKey,
  contextLabel = "Investigation Note",
  evidenceText = "",
  compact = false,
  onSendToReport,
}: AnalystNotebookProps) {
  const [notes, setNotes] = useState<AnalystNoteEntry[]>(() => loadNotes(contextKey));
  const [activeId, setActiveId] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [aiDraft, setAiDraft] = useState<string | null>(null);

  useEffect(() => {
    const loaded = loadNotes(contextKey);
    setNotes(loaded);
    if (loaded.length > 0) {
      setActiveId(loaded[0].id);
      setTitle(loaded[0].title);
      setBody(loaded[0].body);
    } else {
      setActiveId(null);
      setTitle("");
      setBody("");
    }
    setAiDraft(null);
  }, [contextKey]);

  const handleSave = () => {
    const cleanTitle = title.trim() || `${contextLabel} — ${new Date().toLocaleDateString("en-IN")}`;
    const cleanBody = body.trim();
    if (!cleanBody) {
      setStatusMsg("Write an observation or finding before saving.");
      return;
    }

    const now = new Date().toISOString();
    let updated: AnalystNoteEntry[];
    if (activeId) {
      updated = notes.map((n) =>
        n.id === activeId ? { ...n, title: cleanTitle, body: cleanBody, updatedAt: now } : n
      );
    } else {
      const entry: AnalystNoteEntry = {
        id: `note-${Date.now()}`,
        contextKey,
        title: cleanTitle,
        body: cleanBody,
        tags: [],
        updatedAt: now,
      };
      updated = [entry, ...notes];
      setActiveId(entry.id);
    }

    setNotes(updated);
    saveNotes(contextKey, updated);
    setTitle(cleanTitle);
    setStatusMsg("Saved to analyst notebook.");
    setTimeout(() => setStatusMsg(null), 2500);
  };

  const handleNew = () => {
    setActiveId(null);
    setTitle("");
    setBody("");
    setAiDraft(null);
  };

  const handleDelete = (id: string) => {
    const remaining = notes.filter((n) => n.id !== id);
    setNotes(remaining);
    saveNotes(contextKey, remaining);
    if (activeId === id) {
      if (remaining.length > 0) {
        setActiveId(remaining[0].id);
        setTitle(remaining[0].title);
        setBody(remaining[0].body);
      } else {
        handleNew();
      }
    }
  };

  const insertTemplate = (kind: "finding" | "observation" | "pivot") => {
    const templates = {
      finding:
        "## Key Finding\n- **Assessment:** \n- **Confidence:** Medium / High\n- **Evidence:** \n- **Recommended Action:** \n",
      observation:
        "## Analyst Observation\n- **Observed Indicator / Behavior:** \n- **Context:** \n- **Relevance:** \n",
      pivot:
        "## Next Pivots\n1. Check related domains / passive DNS\n2. Correlate hashes & C2 infrastructure\n3. Verify affected internal assets\n",
    };
    setBody((prev) => (prev ? `${prev.trim()}\n\n${templates[kind]}` : templates[kind]));
  };

  const runAiAssist = async (mode: "summarize" | "finding" | "pivots") => {
    const sourceText = body.trim() || evidenceText.trim();
    if (!sourceText) {
      setStatusMsg("Add note text or select evidence first.");
      return;
    }
    setAiBusy(true);
    setAiDraft(null);
    try {
      const promptMap = {
        summarize: `Summarize this CTI evidence concisely in 3 bullet points for an analyst:\n\n${sourceText}`,
        finding: `Rewrite these raw analyst notes into a crisp, evidence-driven CTI finding (Assessment, Impact, Next Steps). Do not invent facts:\n\n${sourceText}`,
        pivots: `Based only on this CTI context, suggest 3 concrete threat hunting pivots (IOC, infrastructure, or behavioral):\n\n${sourceText}`,
      };
      const res = await fetch("/api/v1/ai/assist", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: promptMap[mode], mode }),
      }).catch(() => null);

      if (res && res.ok) {
        const data = await res.json();
        const text = String(data?.response || data?.output || data?.text || "").trim();
        if (text) {
          setAiDraft(text);
          return;
        }
      }

      // Structured local fallback when AI endpoint is unavailable (never invents facts)
      const lines = sourceText
        .split(/\n+/)
        .map((l) => l.trim())
        .filter(Boolean)
        .slice(0, 4);
      if (mode === "summarize") {
        setAiDraft(
          `[Draft Summary — Review Required]\n${lines.map((l) => `- ${l.slice(0, 140)}`).join("\n")}`
        );
      } else if (mode === "finding") {
        setAiDraft(
          `[Draft Finding — Review Required]\n**Observation:** ${lines[0] || "Review selected evidence."}\n**Analyst Context:** ${lines.slice(1).join(" ") || "Correlate with internal telemetry."}\n**Next Action:** Validate scope and document in Report Studio.`
        );
      } else {
        setAiDraft(
          `[Suggested Pivots — Review Required]\n1. Search linked IOCs/CVEs across Global & India Feeds.\n2. Pivot on shared infrastructure, certificates, or campaign tags.\n3. Check SIEM/EDR telemetry for matching host or network artifacts.`
        );
      }
    } finally {
      setAiBusy(false);
    }
  };

  const activeEntry = notes.find((n) => n.id === activeId) || null;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-3.5 text-slate-100">
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-white">
            Analyst Notebook · {contextLabel}
          </h3>
          <p className="text-[11px] text-slate-400">
            Write structured observations, findings, and save your research trail.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={handleNew}
            className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-200 hover:bg-slate-700"
          >
            + New Note
          </button>
          <button
            type="button"
            onClick={handleSave}
            className="rounded-md bg-sky-500 px-3 py-1 text-[11px] font-bold text-slate-950 hover:bg-sky-400"
          >
            Save Note
          </button>
          {onSendToReport && activeEntry && (
            <button
              type="button"
              onClick={() => onSendToReport(activeEntry)}
              className="rounded-md border border-teal-500/40 bg-teal-500/15 px-2.5 py-1 text-[11px] font-semibold text-teal-200 hover:bg-teal-500/25"
            >
              Send to Report
            </button>
          )}
        </div>
      </div>

      {/* Saved Notes Pills */}
      {notes.length > 0 && (
        <div className="mb-2.5 flex flex-wrap items-center gap-1.5">
          {notes.map((n) => (
            <div
              key={n.id}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] ${
                n.id === activeId
                  ? "border-sky-400 bg-sky-500/15 text-sky-200"
                  : "border-slate-800 bg-slate-950 text-slate-300"
              }`}
            >
              <button
                type="button"
                onClick={() => {
                  setActiveId(n.id);
                  setTitle(n.title);
                  setBody(n.body);
                  setAiDraft(null);
                }}
                className="max-w-[180px] truncate font-medium"
              >
                {n.title}
              </button>
              <button
                type="button"
                onClick={() => handleDelete(n.id)}
                title="Remove note"
                className="text-slate-400 hover:text-rose-300"
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Editor Area */}
      <div className="space-y-2">
        <input
          type="text"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="Note or finding title (e.g., SideWinder C2 infrastructure correlation)"
          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-semibold text-white placeholder-slate-500 focus:border-sky-400 focus:outline-none"
        />

        {/* Quick Structure & AI Assist Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] font-semibold uppercase text-slate-400">Insert:</span>
            <button
              type="button"
              onClick={() => insertTemplate("observation")}
              className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200 hover:bg-slate-700"
            >
              + Observation
            </button>
            <button
              type="button"
              onClick={() => insertTemplate("finding")}
              className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200 hover:bg-slate-700"
            >
              + Finding
            </button>
            <button
              type="button"
              onClick={() => insertTemplate("pivot")}
              className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200 hover:bg-slate-700"
            >
              + Pivots
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] font-semibold uppercase text-sky-400">AI Assist:</span>
            <button
              type="button"
              disabled={aiBusy}
              onClick={() => void runAiAssist("summarize")}
              className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold text-sky-200 hover:bg-sky-500/20 disabled:opacity-50"
            >
              Summarize
            </button>
            <button
              type="button"
              disabled={aiBusy}
              onClick={() => void runAiAssist("finding")}
              className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold text-sky-200 hover:bg-sky-500/20 disabled:opacity-50"
            >
              Draft Finding
            </button>
            <button
              type="button"
              disabled={aiBusy}
              onClick={() => void runAiAssist("pivots")}
              className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold text-sky-200 hover:bg-sky-500/20 disabled:opacity-50"
            >
              Suggest Pivots
            </button>
          </div>
        </div>

        <textarea
          value={body}
          onChange={(e) => setBody(e.target.value)}
          rows={compact ? 5 : 8}
          placeholder="Document your hypothesis, observations, linked IOCs, and conclusions..."
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs leading-relaxed text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
        />

        {statusMsg && <p className="text-[11px] font-medium text-teal-300">{statusMsg}</p>}

        {/* AI Suggestion Box (Subordinate to Analyst Review) */}
        {aiDraft && (
          <div className="rounded-lg border border-sky-500/40 bg-slate-950 p-3">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-sky-300">
                AI Assist Draft (Analyst Review Required)
              </span>
              <div className="flex gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setBody((prev) => (prev ? `${prev.trim()}\n\n${aiDraft}` : aiDraft));
                    setAiDraft(null);
                  }}
                  className="rounded bg-sky-500 px-2 py-0.5 text-[10px] font-bold text-slate-950 hover:bg-sky-400"
                >
                  Append to Note
                </button>
                <button
                  type="button"
                  onClick={() => setAiDraft(null)}
                  className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:bg-slate-700"
                >
                  Dismiss
                </button>
              </div>
            </div>
            <pre className="whitespace-pre-wrap font-sans text-xs leading-relaxed text-slate-200">{aiDraft}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
