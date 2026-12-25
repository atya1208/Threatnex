import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface OsintEngineMeta {
  id: string;
  display_name: string;
  configured: boolean;
  supported_types: string[];
}

interface OsintEngineResult {
  provider: string;
  display_name: string;
  configured: boolean;
  status: string;
  verdict: string;
  malicious_count: number | null;
  summary: string;
  pivot_url: string | null;
  cached: boolean;
  observed_at: string;
  tags: string[];
}

interface OsintSearchResponse {
  ioc_type: string;
  defanged_value: string;
  normalized_value: string;
  tlp: string;
  opsec_blocked: boolean;
  opsec_reason: string | null;
  results: OsintEngineResult[];
}

interface UnifiedOsintSearchPanelProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function safePivotUrl(raw: string | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function UnifiedOsintSearchPanel({ currentUser, csrfToken }: UnifiedOsintSearchPanelProps) {
  const canSave = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const [engines, setEngines] = useState<OsintEngineMeta[]>([]);
  const [indicator, setIndicator] = useState("");
  const [tlp, setTlp] = useState("tlp_amber");
  const [forceRefresh, setForceRefresh] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [response, setResponse] = useState<OsintSearchResponse | null>(null);

  useEffect(() => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    void globalThis
      .fetch(`${apiBaseUrl}/enrichment/osint-engines`, {
        method: "GET",
        credentials: "include",
      })
      .then(async (r) => {
        if (!r.ok) return;
        const body = (await r.json()) as { engines?: OsintEngineMeta[] };
        if (Array.isArray(body.engines)) setEngines(body.engines);
      })
      .catch(() => {});
  }, [currentUser]);

  const handleSearch = async (e: FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    setLoading(true);
    setError(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/enrichment/osint-search`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          indicator: indicator.trim(),
          tlp,
          force_refresh: forceRefresh,
        }),
      });
      const body = (await resp.json().catch(() => null)) as
        | (OsintSearchResponse & { detail?: string })
        | null;
      if (!resp.ok) {
        throw new Error(body?.detail ?? `OSINT search failed (HTTP ${resp.status}).`);
      }
      setResponse(body);
    } catch (err) {
      setError(err instanceof Error ? err.message : "OSINT search failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleSaveToIoc = async () => {
    if (!response || !csrfToken || !canSave) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          ioc_type: response.ioc_type,
          value: response.normalized_value,
          source_name: "unified-osint-search",
          classification: response.tlp,
          on_duplicate: "merge_sighting",
        }),
      });
      if (!resp.ok) {
        const b = (await resp.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(b?.detail ?? `Save IOC failed (HTTP ${resp.status}).`);
      }
      setNotice(`Saved ${response.defanged_value} to IOC Manager.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save IOC.");
    } finally {
      setSaving(false);
    }
  };

  if (!currentUser) return null;

  return (
    <section
      className="sub-card"
      aria-label="Unified OSINT Search"
      style={{ backdropFilter: "var(--glass-blur)", marginBottom: "1rem" }}
    >
      <div className="sub-card-header">
        <h3 className="sub-card-title">Unified Multi-Engine OSINT Search</h3>
        <div className="flag-row" aria-label="OSINT engine status">
          {engines.map((eng) => (
            <span
              key={eng.id}
              className={`tiny-pill ${eng.configured ? "" : "tiny-pill-muted"}`}
              title={eng.configured ? "Live lookup enabled via env" : "Pivot link only (key unset)"}
            >
              {eng.display_name}: {eng.configured ? "Configured" : "Pivot Only"}
            </span>
          ))}
        </div>
      </div>

      <form
        onSubmit={(e) => void handleSearch(e)}
        style={{ display: "flex", flexWrap: "wrap", gap: "0.6rem", alignItems: "flex-end" }}
      >
        <label className="form-field" style={{ flex: "1 1 260px" }}>
          <span>Indicator (IP / Domain / Hash / URL)</span>
          <input
            type="text"
            className="filter-input"
            placeholder="e.g. 8.8.8.8, example.com, SHA-256..."
            value={indicator}
            onChange={(e) => setIndicator(e.target.value)}
            required
          />
        </label>
        <label className="form-field" style={{ flex: "0 1 140px" }}>
          <span>TLP</span>
          <select
            className="filter-input"
            value={tlp}
            onChange={(e) => setTlp(e.target.value)}
          >
            <option value="tlp_clear">TLP:CLEAR</option>
            <option value="tlp_green">TLP:GREEN</option>
            <option value="tlp_amber">TLP:AMBER</option>
            <option value="tlp_red">TLP:RED (OPSEC Block)</option>
          </select>
        </label>
        <label
          className="revision-meta"
          style={{ display: "inline-flex", alignItems: "center", gap: "0.3rem" }}
        >
          <input
            type="checkbox"
            checked={forceRefresh}
            onChange={(e) => setForceRefresh(e.target.checked)}
          />
          Force refresh
        </label>
        <button type="submit" className="action-btn" disabled={loading}>
          {loading ? "Searching..." : "Search OSINT"}
        </button>
      </form>

      {error && (
        <div className="error-box" role="alert" style={{ marginTop: "0.6rem" }}>
          {error}
        </div>
      )}
      {notice && (
        <div className="ok-box" role="status" style={{ marginTop: "0.6rem" }}>
          {notice}
        </div>
      )}

      {response && (
        <div style={{ marginTop: "0.8rem" }}>
          <div className="sub-card-header">
            <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.85rem" }}>
              <span>{response.ioc_type.toUpperCase()}:</span>{" "}
              <strong>{response.defanged_value}</strong>
              {response.opsec_blocked && (
                <span className="epistemic-badge epistemic-hypothesis" style={{ marginLeft: "8px" }}>
                  OPSEC Blocked
                </span>
              )}
            </div>
            {canSave && (
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                disabled={saving}
                onClick={() => void handleSaveToIoc()}
              >
                {saving ? "Saving..." : "Save to IOC Manager"}
              </button>
            )}
          </div>
          <div className="table-scroll">
            <table className="schema-table" style={{ fontSize: "12.5px" }}>
              <thead>
                <tr>
                  <th>Engine</th>
                  <th>Status</th>
                  <th>Verdict</th>
                  <th>Matches</th>
                  <th>Summary</th>
                  <th>Pivot</th>
                </tr>
              </thead>
              <tbody>
                {response.results.map((r) => {
                  const safeUrl = safePivotUrl(r.pivot_url);
                  return (
                    <tr key={r.provider}>
                      <td>
                        {r.display_name}
                        {r.cached && (
                          <span className="tiny-pill tiny-pill-muted" style={{ marginLeft: "6px" }}>
                            Cached
                          </span>
                        )}
                      </td>
                      <td>{r.status}</td>
                      <td>{r.verdict}</td>
                      <td style={{ fontFamily: "var(--font-mono)" }}>
                        {r.malicious_count ?? "—"}
                      </td>
                      <td>{r.summary}</td>
                      <td>
                        {safeUrl ? (
                          <a href={safeUrl} target="_blank" rel="noopener noreferrer">
                            Open Pivot
                          </a>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
