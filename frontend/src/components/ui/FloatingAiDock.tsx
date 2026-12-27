import { useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import { extractSafeApiError } from "../../lib/errorSafety";
import { IconClose } from "./Icons";

export interface IntelQueryResult {
  entity_type: string;
  id: string;
  title: string;
  summary: string;
  severity: string;
  region: string;
  route: string;
  timestamp: string | null;
}

interface FloatingAiDockProps {
  onNavigate?: (route: string) => void;
}

const QUICK_PROMPTS = [
  "Today's India news",
  "Latest CERT-In advisories",
  "Critical IOCs",
  "Recent campaigns",
];

function formatEntityLabel(raw: string): string {
  if (raw === "advisory") return "CERT-In Advisory";
  if (raw === "ioc") return "IOC";
  if (raw === "campaign") return "Campaign";
  return "Intel Item";
}

function severityClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "critical") return "sev-badge sev-critical";
  if (s === "high") return "sev-badge sev-high";
  if (s === "medium") return "sev-badge sev-medium";
  return "tiny-pill tiny-pill-muted";
}

export function FloatingAiDock({ onNavigate }: FloatingAiDockProps) {
  const [open, setOpen] = useState(false);
  const [fullScreen, setFullScreen] = useState(false);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<IntelQueryResult[]>([]);
  const [lastQuery, setLastQuery] = useState<string | null>(null);

  const runSearch = async (rawQuery: string) => {
    const trimmed = rawQuery.trim();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    setLastQuery(trimmed);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ai/query-intel`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "include",
        body: JSON.stringify({ query: trimmed, limit: 12 }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) {
        throw new Error(extractSafeApiError(body, resp.status, "AI intel search"));
      }
      const list = (body as { results?: IntelQueryResult[] })?.results ?? [];
      setResults(Array.isArray(list) ? list : []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to search intelligence.");
      setResults([]);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    void runSearch(query);
  };

  const handleOpenResult = (route: string) => {
    const clean = route.replace(/^#\/?/, "");
    if (onNavigate) {
      onNavigate(clean);
    } else {
      globalThis.location.hash = `#/${clean}`;
    }
    setOpen(false);
  };

  if (!open) {
    return (
      <button
        type="button"
        className="ai-dock-fab"
        aria-label="Open AI Assistant"
        onClick={() => setOpen(true)}
      >
        <span>AI Assistant</span>
      </button>
    );
  }

  return (
    <div
      className={`ai-dock-panel ${fullScreen ? "ai-dock-panel-fullscreen" : ""}`}
      role="dialog"
      aria-label="Global AI Assistant"
    >
      <div className="ai-dock-header">
        <div>
          <strong>AI Assistant</strong>
          <div className="revision-meta">Offline CTI Search (Zero-Cost)</div>
        </div>
        <div className="action-row">
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={() => setFullScreen((prev) => !prev)}
          >
            {fullScreen ? "Restore Window" : "Expand Full-Screen"}
          </button>
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            aria-label="Close AI Assistant"
            onClick={() => setOpen(false)}
          >
            <IconClose size={14} />
          </button>
        </div>
      </div>

      <div className="ai-dock-chips" role="group" aria-label="Quick prompts">
        {QUICK_PROMPTS.map((chip) => (
          <button
            key={chip}
            type="button"
            className="tab-btn"
            disabled={busy}
            onClick={() => {
              setQuery(chip);
              void runSearch(chip);
            }}
          >
            {chip}
          </button>
        ))}
      </div>

      <div className="ai-dock-body">
        {error && (
          <div className="error-box" role="alert">
            {error}
          </div>
        )}
        {!busy && lastQuery && results.length === 0 && !error && (
          <p className="muted-line">No matching intelligence records found for &ldquo;{lastQuery}&rdquo;.</p>
        )}
        {!lastQuery && !busy && (
          <p className="muted-line">
            Ask in plain English or enter an IP, CVE, hash, region (e.g., India), or source (CERT-In).
          </p>
        )}
        {busy && <p className="muted-line">Searching feeds, advisories, IOCs, and campaigns...</p>}
        {results.length > 0 && (
          <div className="ai-dock-results">
            {results.map((item) => (
              <button
                key={`${item.entity_type}-${item.id}`}
                type="button"
                className="ai-dock-result-card"
                onClick={() => handleOpenResult(item.route)}
              >
                <div className="ai-dock-result-top">
                  <span className="tiny-pill tiny-pill-muted">{formatEntityLabel(item.entity_type)}</span>
                  <span className={severityClass(item.severity)}>{item.severity.toUpperCase()}</span>
                </div>
                <div className="ai-dock-result-title">{item.title}</div>
                {item.summary && <div className="revision-meta">{item.summary}</div>}
              </button>
            ))}
          </div>
        )}
      </div>

      <form className="ai-dock-form" onSubmit={handleSubmit}>
        <input
          type="text"
          className="filter-input"
          aria-label="AI Assistant query"
          placeholder="Ask about India news, CERT-In, CVE, IP, or hash..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button type="submit" className="action-btn" disabled={busy || !query.trim()}>
          {busy ? "Searching..." : "Ask"}
        </button>
      </form>
    </div>
  );
}
