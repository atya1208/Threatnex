import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

export type ChatMode = "intel_search" | "ai_research" | "ioc_investigation" | "general_knowledge";

interface ConversationItem {
  id: string;
  title: string;
  default_mode: ChatMode;
  visibility: string;
  is_saved_research: boolean;
  linked_hunt_case_id: string | null;
  owner_user_id: string;
  created_at: string;
  updated_at: string;
}

interface CitationItem {
  entity_type?: string;
  id?: string;
  label?: string;
  source_name?: string;
  classification?: string;
  published_at?: string | null;
  observed_at?: string | null;
  retrieved_at?: string | null;
}

interface ExtractedIoc {
  type: string;
  raw_value: string;
  normalized_value: string;
  defanged_value: string;
}

interface ChatMessageItem {
  id: string;
  role: "user" | "assistant" | "system";
  mode: ChatMode;
  content: string;
  citations_json: CitationItem[];
  observed_vs_inferred_json: {
    observed_data?: Array<Record<string, unknown>>;
    inferred_relationships?: Array<Record<string, unknown>>;
  };
  extracted_iocs_json: ExtractedIoc[];
  provider_used: string | null;
  is_offline_fallback: boolean;
  model_knowledge_only: boolean;
  unavailable_sources?: string[];
  pivot_suggestions?: string[];
  created_at?: string;
}

interface ChatWorkbenchProps {
  currentUser: AuthUser;
  csrfToken: string | null;
  activeModelLabel: string;
}

const MODE_OPTIONS: Array<{ key: ChatMode; label: string; hint: string }> = [
  { key: "intel_search", label: "Intel Search", hint: "Fast Neon FTS (no LLM)" },
  { key: "ai_research", label: "AI Research", hint: "Neon + local Ollama" },
  { key: "ioc_investigation", label: "IOC Investigation", hint: "Observed vs. Inferred" },
  { key: "general_knowledge", label: "General CTI", hint: "Conceptual Q&A" },
];

const STARTER_CHIPS: Array<{ role: string; label: string; mode: ChatMode; query: string }> = [
  {
    role: "SOC",
    label: "Triage IP 198.51.100.42",
    mode: "ioc_investigation",
    query: "198.51.100.42",
  },
  {
    role: "HUNTER",
    label: "MITRE T1566 Phishing",
    mode: "intel_search",
    query: "T1566 phishing",
  },
  {
    role: "ANALYST",
    label: "India banking phishing",
    mode: "ai_research",
    query: "Summarize recent phishing campaigns affecting Indian banking portals",
  },
  {
    role: "CONCEPT",
    label: "Defending spearphishing",
    mode: "general_knowledge",
    query: "Explain best practices for defending against spearphishing",
  },
];

export function ChatWorkbench({
  currentUser,
  csrfToken,
  activeModelLabel,
}: ChatWorkbenchProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";

  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [filterSaved, setFilterSaved] = useState(false);
  const [conversations, setConversations] = useState<ConversationItem[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState("");

  const [mode, setMode] = useState<ChatMode>("intel_search");
  const [input, setInput] = useState("");
  const [includeAmber, setIncludeAmber] = useState(false);
  const [loadingStage, setLoadingStage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expandedCitations, setExpandedCitations] = useState<Record<string, boolean>>({});
  const [iocModal, setIocModal] = useState<{ convId: string; iocs: ExtractedIoc[] } | null>(null);
  const [selectedIocs, setSelectedIocs] = useState<Record<string, boolean>>({});

  const abortRef = useRef<AbortController | null>(null);

  const authHeaders = useMemo(
    () => ({
      "Content-Type": "application/json",
      ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
    }),
    [csrfToken]
  );

  const loadConversations = useCallback(async () => {
    try {
      const res = await fetch(`${apiBase}/ai-assistant/chat/conversations`, {
        credentials: "include",
      });
      if (!res.ok) return;
      const data = (await res.json()) as ConversationItem[];
      setConversations(Array.isArray(data) ? data : []);
    } catch {
      // keep existing state cleanly
    }
  }, [apiBase]);

  useEffect(() => {
    void loadConversations();
  }, [loadConversations]);

  const openConversation = useCallback(
    async (convId: string) => {
      setError(null);
      setNotice(null);
      try {
        const res = await fetch(`${apiBase}/ai-assistant/chat/conversations/${convId}`, {
          credentials: "include",
        });
        if (!res.ok) {
          throw new Error(`Failed to open conversation (HTTP ${res.status}).`);
        }
        const body = (await res.json()) as {
          conversation: ConversationItem;
          messages: ChatMessageItem[];
        };
        setActiveConvId(body.conversation.id);
        setMessages(body.messages ?? []);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load conversation.");
      }
    },
    [apiBase]
  );

  const handleNewChat = () => {
    abortRef.current?.abort();
    setLoadingStage(null);
    setActiveConvId(null);
    setMessages([]);
    setNotice(null);
    setError(null);
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setLoadingStage(null);
    setNotice("Request cancelled.");
  };

  const submitQuery = async (overrideQuery?: string, overrideMode?: ChatMode) => {
    const q = (overrideQuery ?? input).trim();
    const m = overrideMode ?? mode;
    if (!q || loadingStage) return;

    setError(null);
    setNotice(null);
    if (!overrideQuery) setInput("");
    if (overrideMode) setMode(overrideMode);

    const tempUserMsg: ChatMessageItem = {
      id: `tmp-u-${Date.now()}`,
      role: "user",
      mode: m,
      content: q,
      citations_json: [],
      observed_vs_inferred_json: {},
      extracted_iocs_json: [],
      provider_used: null,
      is_offline_fallback: false,
      model_knowledge_only: false,
    };
    setMessages((prev) => [...prev, tempUserMsg]);

    const controller = new AbortController();
    abortRef.current = controller;
    setLoadingStage("Searching authorised THREATNEX records...");
    const stageTimer =
      m === "ai_research" || m === "general_knowledge"
        ? globalThis.setTimeout(() => {
            setLoadingStage(`Generating with ${activeModelLabel}...`);
          }, 250)
        : null;

    try {
      const res = await fetch(`${apiBase}/ai-assistant/chat/query`, {
        method: "POST",
        credentials: "include",
        headers: authHeaders,
        signal: controller.signal,
        body: JSON.stringify({
          query: q,
          mode: m,
          conversation_id: activeConvId,
          include_amber: includeAmber,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Search failed (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as {
        conversation_id: string;
        message_id: string;
        mode: ChatMode;
        content: string;
        citations: CitationItem[];
        observed_vs_inferred: {
          observed_data?: Array<Record<string, unknown>>;
          inferred_relationships?: Array<Record<string, unknown>>;
        };
        extracted_iocs: ExtractedIoc[];
        provider_used: string | null;
        is_offline_fallback: boolean;
        model_knowledge_only: boolean;
        unavailable_sources?: string[];
        pivot_suggestions?: string[];
      };
      setActiveConvId(data.conversation_id);
      setMessages((prev) => [
        ...prev,
        {
          id: data.message_id,
          role: "assistant",
          mode: data.mode,
          content: data.content,
          citations_json: data.citations ?? [],
          observed_vs_inferred_json: data.observed_vs_inferred ?? {},
          extracted_iocs_json: data.extracted_iocs ?? [],
          provider_used: data.provider_used,
          is_offline_fallback: Boolean(data.is_offline_fallback),
          model_knowledge_only: Boolean(data.model_knowledge_only),
          unavailable_sources: data.unavailable_sources ?? [],
          pivot_suggestions: data.pivot_suggestions ?? [],
        },
      ]);
      void loadConversations();
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setError(err instanceof Error ? err.message : "Query failed.");
    } finally {
      if (stageTimer !== null) globalThis.clearTimeout(stageTimer);
      abortRef.current = null;
      setLoadingStage(null);
    }
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void submitQuery();
    }
  };

  const handleRenameSubmit = async (id: string) => {
    if (!renameText.trim()) return;
    try {
      const res = await fetch(`${apiBase}/ai-assistant/chat/conversations/${id}`, {
        method: "PATCH",
        credentials: "include",
        headers: authHeaders,
        body: JSON.stringify({ title: renameText.trim() }),
      });
      if (!res.ok) throw new Error("Rename failed.");
      setRenamingId(null);
      setRenameText("");
      await loadConversations();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rename failed.");
    }
  };

  const handleDeleteConv = async (id: string) => {
    try {
      const res = await fetch(`${apiBase}/ai-assistant/chat/conversations/${id}`, {
        method: "DELETE",
        credentials: "include",
        headers: authHeaders,
      });
      if (!res.ok) throw new Error("Delete failed.");
      if (activeConvId === id) handleNewChat();
      await loadConversations();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed.");
    }
  };

  const handleSaveResearch = async () => {
    if (!activeConvId) return;
    const res = await fetch(
      `${apiBase}/ai-assistant/chat/conversations/${activeConvId}/save-to-research`,
      { method: "POST", credentials: "include", headers: authHeaders }
    );
    if (res.ok) {
      setNotice("Saved to Research Workspace.");
      await loadConversations();
    }
  };

  const handleConvertHunt = async () => {
    if (!activeConvId) return;
    const res = await fetch(
      `${apiBase}/ai-assistant/chat/conversations/${activeConvId}/convert-to-investigation`,
      {
        method: "POST",
        credentials: "include",
        headers: authHeaders,
        body: JSON.stringify({ priority: "medium" }),
      }
    );
    if (res.ok) {
      const data = (await res.json()) as { hunt_case_id: string; reused: boolean };
      setNotice(
        data.reused
          ? `Already linked to hunt case ${data.hunt_case_id.slice(0, 8)}.`
          : `Converted to hunt case ${data.hunt_case_id.slice(0, 8)}.`
      );
    }
  };

  const handleExtractIocs = async () => {
    if (!activeConvId) return;
    const res = await fetch(
      `${apiBase}/ai-assistant/chat/conversations/${activeConvId}/extract-iocs`,
      { method: "POST", credentials: "include", headers: authHeaders }
    );
    if (res.ok) {
      const data = (await res.json()) as { iocs: ExtractedIoc[] };
      const iocs = data.iocs ?? [];
      const initSel: Record<string, boolean> = {};
      iocs.forEach((i) => {
        initSel[i.normalized_value] = true;
      });
      setSelectedIocs(initSel);
      setIocModal({ convId: activeConvId, iocs });
    }
  };

  const handleSendIocsToManager = async () => {
    if (!iocModal) return;
    const res = await fetch(
      `${apiBase}/ai-assistant/chat/conversations/${iocModal.convId}/send-iocs-to-manager`,
      {
        method: "POST",
        credentials: "include",
        headers: authHeaders,
        body: JSON.stringify({
          source_name: "AI Chat Extraction",
          classification: "tlp_green",
        }),
      }
    );
    if (res.ok) {
      const data = (await res.json()) as { created_count: number };
      setNotice(`Sent IOCs to IOC Manager (${data.created_count} created).`);
      setIocModal(null);
    }
  };

  const handleExportMarkdown = (msg: ChatMessageItem) => {
    const md = [
      `# THREATNEX AI Research Export (${msg.mode})`,
      msg.is_offline_fallback ? "**Badge:** Offline Fallback (Non-LLM)" : "",
      msg.model_knowledge_only
        ? "**Badge:** Model Knowledge Only — Not Retrieved Current Intel"
        : "",
      "",
      msg.content,
    ]
      .filter(Boolean)
      .join("\n");
    const url = URL.createObjectURL(new Blob([md], { type: "text/markdown;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `threatnex-chat-${msg.id.slice(0, 8)}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const visibleConvs = filterSaved
    ? conversations.filter((c) => c.is_saved_research)
    : conversations;

  const composerCard = (
    <div className="rounded-2xl border border-slate-700/80 bg-slate-950/90 p-2.5 shadow-lg shadow-black/25 focus-within:border-sky-500/70">
      <textarea
        rows={messages.length === 0 ? 3 : 2}
        value={input}
        onChange={(e) => setInput(e.target.value)}
        onKeyDown={handleKeyDown}
        placeholder="Ask a CTI question or paste IPs, domains, hashes, CVEs, or ATT&CK IDs..."
        aria-label="CTI chat search input"
        className="w-full resize-none bg-transparent px-1.5 py-1 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
      />
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2">
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Search mode">
          {MODE_OPTIONS.map((opt) => (
            <button
              key={opt.key}
              type="button"
              title={opt.hint}
              onClick={() => setMode(opt.key)}
              className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                mode === opt.key
                  ? "border-sky-500/60 bg-sky-500/20 text-sky-200"
                  : "border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2.5">
          <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-300">
            <input
              type="checkbox"
              checked={includeAmber}
              onChange={(e) => setIncludeAmber(e.target.checked)}
              className="accent-amber-500"
            />
            Include TLP:AMBER
          </label>
          {loadingStage ? (
            <button
              type="button"
              onClick={handleCancel}
              className="rounded-lg border border-rose-500/50 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/30"
            >
              Stop
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void submitQuery()}
              disabled={!input.trim()}
              className="rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-45"
            >
              Search
            </button>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div
      className={`grid gap-4 transition-all ${
        sidebarOpen ? "lg:grid-cols-[260px_1fr]" : "lg:grid-cols-[56px_1fr]"
      }`}
    >
      {/* Collapsible left sidebar */}
      <aside className="rounded-xl border border-slate-800/90 bg-slate-900/60 p-2.5">
        <div className="mb-2.5 flex items-center justify-between gap-1.5">
          {sidebarOpen && (
            <button
              type="button"
              onClick={handleNewChat}
              className="flex-1 rounded-lg border border-sky-500/40 bg-sky-600/90 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500"
            >
              + New Chat
            </button>
          )}
          <button
            type="button"
            onClick={() => setSidebarOpen((v) => !v)}
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-slate-700/80 bg-slate-800/70 text-sm text-slate-300 transition hover:border-slate-600 hover:text-white"
            aria-label="Toggle conversations sidebar"
            title={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
          >
            {sidebarOpen ? "‹" : "›"}
          </button>
        </div>

        {sidebarOpen && (
          <>
            <div className="mb-2.5 flex gap-1 rounded-lg border border-slate-800 bg-slate-950/70 p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setFilterSaved(false)}
                className={`flex-1 rounded-md px-2 py-1 font-medium transition ${
                  !filterSaved
                    ? "border border-slate-700 bg-slate-800 text-slate-100"
                    : "border border-transparent text-slate-300 hover:text-white"
                }`}
              >
                All Conversations
              </button>
              <button
                type="button"
                onClick={() => setFilterSaved(true)}
                className={`flex-1 rounded-md px-2 py-1 font-medium transition ${
                  filterSaved
                    ? "border border-slate-700 bg-slate-800 text-slate-100"
                    : "border border-transparent text-slate-300 hover:text-white"
                }`}
              >
                Saved Research
              </button>
            </div>

            <div className="space-y-1.5">
              {visibleConvs.length === 0 ? (
                <p className="px-1 py-2 text-xs text-slate-400">No conversations yet.</p>
              ) : (
                visibleConvs.map((c) => (
                  <div
                    key={c.id}
                    className={`rounded-lg border p-2 text-xs transition ${
                      c.id === activeConvId
                        ? "border-sky-500/60 bg-sky-500/10"
                        : "border-slate-800/90 bg-slate-950/50 hover:border-slate-700"
                    }`}
                  >
                    {renamingId === c.id ? (
                      <div className="flex gap-1">
                        <input
                          value={renameText}
                          onChange={(e) => setRenameText(e.target.value)}
                          className="min-w-0 flex-1 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-xs text-white"
                        />
                        <button
                          type="button"
                          onClick={() => void handleRenameSubmit(c.id)}
                          className="text-sky-400 hover:text-sky-300"
                        >
                          Save
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void openConversation(c.id)}
                        className="block w-full truncate text-left font-medium text-slate-200"
                      >
                        {c.title}
                      </button>
                    )}
                    <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
                      <span>{c.default_mode}</span>
                      {canMutate && (
                        <span className="flex gap-2">
                          <button
                            type="button"
                            className="hover:text-slate-200"
                            onClick={() => {
                              setRenamingId(c.id);
                              setRenameText(c.title);
                            }}
                          >
                            Rename
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteConv(c.id)}
                            className="text-rose-400 hover:text-rose-300"
                          >
                            Delete
                          </button>
                        </span>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </aside>

      {/* Center chat & search workspace */}
      <div className="flex min-h-[480px] flex-col gap-3 rounded-xl border border-slate-800/90 bg-slate-900/50 p-4">
        {error && (
          <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
            {notice}
          </div>
        )}

        {messages.length === 0 ? (
          <div className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center gap-5 py-6">
            <div className="text-center">
              <h3 className="text-lg font-semibold text-slate-100">
                What would you like to investigate?
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                Search authorised THREATNEX records or paste IOCs, CVEs, or MITRE ATT&amp;CK IDs.
              </p>
            </div>

            {composerCard}

            <div className="grid gap-2.5 sm:grid-cols-2">
              {STARTER_CHIPS.map((chip) => (
                <button
                  key={chip.label}
                  type="button"
                  onClick={() => void submitQuery(chip.query, chip.mode)}
                  className="group rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-left transition hover:border-sky-500/50 hover:bg-slate-900/90"
                >
                  <span className="inline-block rounded border border-slate-700 bg-slate-800/90 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-sky-300">
                    {chip.role}
                  </span>
                  <div className="mt-1.5 text-xs font-medium text-slate-200 group-hover:text-white">
                    {chip.label}
                  </div>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <>
            <div className="flex-1 space-y-3 overflow-y-auto">
              {messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-xl border p-3 text-xs ${
                  msg.role === "user"
                    ? "ml-8 border-sky-500/30 bg-sky-500/10 text-slate-100"
                    : "mr-4 border-slate-700 bg-slate-950/70 text-slate-200"
                }`}
              >
                {msg.role === "assistant" && (
                  <div className="mb-2 flex flex-wrap gap-1.5 text-[10px]">
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                      {msg.mode}
                    </span>
                    {msg.is_offline_fallback && (
                      <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-300">
                        Offline Fallback (Non-LLM)
                      </span>
                    )}
                    {msg.model_knowledge_only && (
                      <span className="rounded border border-purple-500/40 bg-purple-500/10 px-2 py-0.5 text-purple-300">
                        Model Knowledge Only — Not Retrieved Current Intel
                      </span>
                    )}
                    {(msg.unavailable_sources?.length ?? 0) > 0 && (
                      <span className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-rose-300">
                        Unavailable sources: {msg.unavailable_sources?.join(", ")}
                      </span>
                    )}
                  </div>
                )}

                <pre className="whitespace-pre-wrap font-sans leading-relaxed">{msg.content}</pre>

                {/* Observed vs. Inferred cards for IOC Investigation */}
                {msg.role === "assistant" && msg.mode === "ioc_investigation" && (
                  <div className="mt-3 grid gap-2 md:grid-cols-2">
                    <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-2">
                      <strong className="text-[11px] text-emerald-300">Observed Data</strong>
                      <p className="mt-1 text-[11px] text-slate-300">
                        {(msg.observed_vs_inferred_json.observed_data ?? []).length} record(s)
                      </p>
                    </div>
                    <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-2">
                      <strong className="text-[11px] text-amber-300">
                        Inferred Relationships &amp; Pivots
                      </strong>
                      <p className="mt-1 text-[11px] text-slate-300">
                        {(msg.observed_vs_inferred_json.inferred_relationships ?? []).length} link(s)
                      </p>
                    </div>
                  </div>
                )}

                {/* Expandable Citations Drawer */}
                {msg.role === "assistant" && msg.citations_json.length > 0 && (
                  <div className="mt-2">
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedCitations((prev) => ({ ...prev, [msg.id]: !prev[msg.id] }))
                      }
                      className="text-[11px] font-medium text-sky-400 hover:underline"
                    >
                      {expandedCitations[msg.id] ? "Hide" : "Show"} Evidence &amp; Citations (
                      {msg.citations_json.length})
                    </button>
                    {expandedCitations[msg.id] && (
                      <ul className="mt-1.5 space-y-1 border-t border-slate-800 pt-1.5 text-[11px]">
                        {msg.citations_json.map((c, idx) => (
                          <li key={`${msg.id}-c-${idx}`} className="text-slate-300">
                            [S{idx + 1}] {c.entity_type} · {c.label} · {c.source_name} ·{" "}
                            <span className="uppercase">{c.classification ?? "unclassified"}</span>
                            {c.observed_at ? ` · obs ${c.observed_at}` : ""}
                            {c.retrieved_at ? ` · ret ${c.retrieved_at}` : ""}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* Analyst action bar */}
                {msg.role === "assistant" && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-slate-800 pt-2">
                    {canMutate && activeConvId && (
                      <>
                        <button
                          type="button"
                          onClick={() => void handleSaveResearch()}
                          className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-sky-500"
                        >
                          Save to Research
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleConvertHunt()}
                          className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-sky-500"
                        >
                          Convert to Investigation
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleExtractIocs()}
                          className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-sky-500"
                        >
                          Extract IOCs
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => handleExportMarkdown(msg)}
                      className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:border-sky-500"
                    >
                      Export
                    </button>
                  </div>
                )}
              </div>
              ))}
            </div>

            {loadingStage && (
              <div className="flex items-center justify-between rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs text-sky-200">
                <span>{loadingStage}</span>
                <button
                  type="button"
                  onClick={handleCancel}
                  className="rounded border border-rose-500/40 bg-rose-500/20 px-2.5 py-0.5 text-[11px] font-medium text-rose-200"
                >
                  Stop / Cancel
                </button>
              </div>
            )}

            {composerCard}
          </>
        )}
      </div>

      {/* Extract IOCs Modal */}
      {iocModal && (
        <div
          role="dialog"
          aria-label="Extract IOCs"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <div className="w-full max-w-md space-y-3 rounded-xl border border-slate-700 bg-slate-900 p-4 text-xs text-slate-200">
            <h3 className="text-sm font-semibold">Extracted Indicators (Defanged)</h3>
            {iocModal.iocs.length === 0 ? (
              <p className="text-slate-400">No IOCs detected in this conversation.</p>
            ) : (
              <ul className="max-h-56 space-y-1.5 overflow-y-auto">
                {iocModal.iocs.map((ioc) => (
                  <li key={`${ioc.type}-${ioc.normalized_value}`} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={Boolean(selectedIocs[ioc.normalized_value])}
                      onChange={(e) =>
                        setSelectedIocs((prev) => ({
                          ...prev,
                          [ioc.normalized_value]: e.target.checked,
                        }))
                      }
                    />
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px]">
                      {ioc.type}
                    </span>
                    <span className="font-mono">{ioc.defanged_value}</span>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setIocModal(null)}
                className="rounded border border-slate-700 px-3 py-1.5"
              >
                Close
              </button>
              {canMutate && iocModal.iocs.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleSendIocsToManager()}
                  className="rounded bg-sky-600 px-3 py-1.5 font-semibold text-white"
                >
                  Send to IOC Manager
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
