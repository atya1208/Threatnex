import { useCallback, useEffect, useMemo, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface TaxiiConnectionItem {
  id: string;
  name: string;
  api_root_url: string;
  collection_id: string;
  auth_mode: "none" | "basic_env" | "bearer_env";
  secret_env_var_name: string | null;
  secret_configured: boolean;
  is_enabled: boolean;
  poll_interval_minutes: number;
  last_added_after: string | null;
  last_status: string;
  last_polled_at: string | null;
  last_error_summary: string | null;
}

interface StixExchangeRunItem {
  id: string;
  direction: string;
  connection_id: string | null;
  status: string;
  objects_total: number;
  objects_imported: number;
  objects_skipped: number;
  objects_exported: number;
  bundle_id: string | null;
  error_summary: string | null;
  created_at: string;
}

interface ImportSummary {
  bundle_id: string | null;
  status: string;
  objects_total: number;
  objects_imported: number;
  objects_skipped: number;
}

interface StixTaxiiViewProps {
  currentUser: AuthUser;
  csrfToken: string | null;
}

const EXPORT_TYPES = [
  "indicator",
  "threat-actor",
  "malware",
  "campaign",
  "vulnerability",
  "relationship",
  "report",
] as const;

export function StixTaxiiView({ currentUser, csrfToken }: StixTaxiiViewProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";
  const isAdmin = currentUser.role === "admin";

  const [connections, setConnections] = useState<TaxiiConnectionItem[]>([]);
  const [runs, setRuns] = useState<StixExchangeRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Export state
  const [selectedExportTypes, setSelectedExportTypes] = useState<string[]>([...EXPORT_TYPES]);
  const [includeAmber, setIncludeAmber] = useState(false);

  // Import state
  const [importText, setImportText] = useState("");
  const [importSource, setImportSource] = useState("STIX 2.1 Bundle Import");
  const [lastSummary, setLastSummary] = useState<ImportSummary | null>(null);

  // Add TAXII connection form (admin only)
  const [connName, setConnName] = useState("");
  const [connUrl, setConnUrl] = useState("");
  const [connCollection, setConnCollection] = useState("");
  const [connAuthMode, setConnAuthMode] = useState<"none" | "basic_env" | "bearer_env">("none");
  const [connEnvVar, setConnEnvVar] = useState("");
  const [connInterval, setConnInterval] = useState("60");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [cRes, rRes] = await Promise.all([
        fetch(`${apiBase}/api/v1/stix-taxii/connections`, { credentials: "include" }),
        fetch(`${apiBase}/api/v1/stix-taxii/runs?limit=25`, { credentials: "include" }),
      ]);
      if (!cRes.ok) {
        const body = (await cRes.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Failed to load TAXII connections (HTTP ${cRes.status}).`);
      }
      setConnections((await cRes.json()) as TaxiiConnectionItem[]);
      if (rRes.ok) {
        setRuns((await rRes.json()) as StixExchangeRunItem[]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load STIX/TAXII view.");
    } finally {
      setLoading(false);
    }
  }, [apiBase]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const toggleExportType = (t: string) => {
    setSelectedExportTypes((prev) =>
      prev.includes(t) ? prev.filter((item) => item !== t) : [...prev, t]
    );
  };

  const handleExportDownload = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/export`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          entity_types: selectedExportTypes,
          limit_per_type: 100,
          include_amber: includeAmber,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `STIX export failed (HTTP ${res.status}).`);
      }
      const excludedTlp = Number(res.headers.get("X-Threatnex-Excluded-TLP") ?? "0") || 0;
      const excludedVis = Number(res.headers.get("X-Threatnex-Excluded-Visibility") ?? "0") || 0;
      const bundle = (await res.json()) as { objects?: unknown[] };
      const jsonText = JSON.stringify(bundle, null, 2);
      const blob = new Blob([jsonText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "threatnex-stix21-bundle.json";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      const excludedNote =
        excludedTlp > 0 || excludedVis > 0
          ? ` (excluded: ${excludedTlp} by TLP gate, ${excludedVis} by visibility)`
          : "";
      setNotice(`Exported ${(bundle.objects ?? []).length} STIX 2.1 object(s)${excludedNote}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "STIX export failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setImportText(text);
    setImportSource(file.name.slice(0, 120));
  };

  const handleImportSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    setLastSummary(null);
    try {
      const parsed = JSON.parse(importText) as Record<string, unknown>;
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/import`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ bundle: parsed, source_name: importSource.trim() || "STIX Import" }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `STIX import failed (HTTP ${res.status}).`);
      }
      const summary = (await res.json()) as ImportSummary;
      setLastSummary(summary);
      setNotice(
        `STIX import complete: ${summary.objects_imported} imported, ${summary.objects_skipped} skipped.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid STIX 2.1 JSON payload.");
    } finally {
      setBusy(false);
    }
  };

  const handleCreateConnection = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/connections`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          name: connName.trim(),
          api_root_url: connUrl.trim(),
          collection_id: connCollection.trim(),
          auth_mode: connAuthMode,
          secret_env_var_name: connAuthMode === "none" ? null : connEnvVar.trim() || null,
          is_enabled: false,
          poll_interval_minutes: Number(connInterval),
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Create connection failed (HTTP ${res.status}).`);
      }
      setConnName("");
      setConnUrl("");
      setConnCollection("");
      setConnEnvVar("");
      setNotice("TAXII 2.1 connection added (disabled by default).");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create TAXII connection.");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleConnection = async (conn: TaxiiConnectionItem) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/connections/${conn.id}`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ is_enabled: !conn.is_enabled }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Toggle failed (HTTP ${res.status}).`);
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Toggle failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteConnection = async (conn: TaxiiConnectionItem) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/connections/${conn.id}`, {
        method: "DELETE",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Delete failed (HTTP ${res.status}).`);
      }
      setNotice(`Deleted TAXII connection ${conn.name}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed.");
    } finally {
      setBusy(false);
    }
  };

  const handlePoll = async (conn: TaxiiConnectionItem) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/stix-taxii/connections/${conn.id}/poll`, {
        method: "POST",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `TAXII poll failed (HTTP ${res.status}).`);
      }
      const summary = (await res.json()) as ImportSummary;
      setNotice(
        `Polled ${conn.name}: ${summary.objects_imported} imported, ${summary.objects_skipped} skipped.`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "TAXII poll failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel" aria-label="STIX 2.1 and TAXII 2.1">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">STIX 2.1 &amp; TAXII 2.1 Exchange (M40–M41)</h2>
          <p className="panel-subtitle">
            Standards-based STIX 2.1 bundle import/export and SSRF-guarded TAXII 2.1 collection
            polling with env-var-only authentication.
          </p>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadAll()} />}
      {notice && (
        <div className="status-card" role="status">
          {notice}
        </div>
      )}

      {loading ? (
        <LoadingSkeleton label="Loading STIX/TAXII connections and runs..." />
      ) : (
        <>
          <div className="sub-card">
            <h3 className="sub-card-title">STIX 2.1 Export (M40)</h3>
            <p className="revision-meta">
              TLP:RED records and private/inaccessible records are automatically excluded from
              exports. TLP:AMBER / TLP:AMBER+STRICT records require explicit consent below.
            </p>
            {canMutate ? (
              <>
                <div className="action-row">
                  {EXPORT_TYPES.map((t) => (
                    <label key={t} className="tiny-pill">
                      <input
                        type="checkbox"
                        checked={selectedExportTypes.includes(t)}
                        onChange={() => toggleExportType(t)}
                      />{" "}
                      {t}
                    </label>
                  ))}
                </div>
                <div className="action-row">
                  <label className="tiny-pill">
                    <input
                      type="checkbox"
                      checked={includeAmber}
                      onChange={(e) => setIncludeAmber(e.target.checked)}
                    />{" "}
                    Include TLP:AMBER (with consent)
                  </label>
                </div>
                <div className="action-row">
                  <button
                    type="button"
                    className="action-btn"
                    disabled={busy || selectedExportTypes.length === 0}
                    onClick={() => void handleExportDownload()}
                  >
                    Download STIX 2.1 JSON
                  </button>
                </div>
              </>
            ) : (
              <p className="revision-meta">
                Read-only viewer role cannot export STIX 2.1 bundles.
              </p>
            )}
          </div>

          {canMutate && (
            <form className="sub-card" onSubmit={(e) => void handleImportSubmit(e)}>
              <h3 className="sub-card-title">STIX 2.1 Import (M40)</h3>
              <div className="meta-grid">
                <label>
                  Source Label
                  <input
                    type="text"
                    value={importSource}
                    onChange={(e) => setImportSource(e.target.value)}
                  />
                </label>
                <label>
                  Upload Local STIX JSON
                  <input
                    type="file"
                    accept=".json,application/json"
                    onChange={(e) => void handleFileUpload(e)}
                  />
                </label>
              </div>
              <label>
                STIX 2.1 Bundle JSON
                <textarea
                  rows={5}
                  required
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                  placeholder='{"type":"bundle","id":"bundle--...","objects":[...]}'
                />
              </label>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={busy || !importText.trim()}>
                  Import STIX 2.1 Bundle
                </button>
              </div>
              {lastSummary && (
                <p className="revision-meta">
                  Result: total={lastSummary.objects_total}, imported={lastSummary.objects_imported}
                  , skipped={lastSummary.objects_skipped}
                </p>
              )}
            </form>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">TAXII 2.1 Connections (M41)</h3>
            {connections.length === 0 ? (
              <EmptyState
                title="No TAXII 2.1 connections configured"
                description="Admins can register HTTPS TAXII 2.1 API roots using environment variable secret references."
              />
            ) : (
              <div className="stack-list">
                {connections.map((conn) => (
                  <article key={conn.id} className="sub-card">
                    <div className="sub-card-header">
                      <div className="action-row">
                        <strong>{conn.name}</strong>
                        <span className="tiny-pill">{conn.last_status}</span>
                        <span className="tiny-pill tiny-pill-muted">
                          {conn.is_enabled ? "enabled" : "disabled"}
                        </span>
                        <span className="tiny-pill tiny-pill-muted">
                          {conn.secret_configured ? "secret_configured" : "secret_missing"}
                        </span>
                      </div>
                      <div className="action-row">
                        {canMutate && (
                          <button
                            type="button"
                            className="action-btn action-btn-compact"
                            disabled={busy || !conn.is_enabled}
                            onClick={() => void handlePoll(conn)}
                          >
                            Poll Now
                          </button>
                        )}
                        {isAdmin && (
                          <>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              disabled={busy}
                              onClick={() => void handleToggleConnection(conn)}
                            >
                              {conn.is_enabled ? "Disable" : "Enable"}
                            </button>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              disabled={busy}
                              onClick={() => void handleDeleteConnection(conn)}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    <p className="revision-meta">
                      Root: {conn.api_root_url} · Collection: {conn.collection_id} · Auth:{" "}
                      {conn.auth_mode} · Interval: {conn.poll_interval_minutes}m
                    </p>
                    {conn.last_error_summary && (
                      <p className="revision-meta">Last error: {conn.last_error_summary}</p>
                    )}
                  </article>
                ))}
              </div>
            )}

            {isAdmin && (
              <form className="sub-card" onSubmit={(e) => void handleCreateConnection(e)}>
                <h4 className="sub-card-title">Add TAXII 2.1 Connection</h4>
                <div className="meta-grid">
                  <label>
                    Name
                    <input
                      type="text"
                      required
                      value={connName}
                      onChange={(e) => setConnName(e.target.value)}
                      placeholder="CERT-In TAXII Feed"
                    />
                  </label>
                  <label>
                    HTTPS API Root URL
                    <input
                      type="url"
                      required
                      value={connUrl}
                      onChange={(e) => setConnUrl(e.target.value)}
                      placeholder="https://taxii.example.org/api2"
                    />
                  </label>
                  <label>
                    Collection ID
                    <input
                      type="text"
                      required
                      value={connCollection}
                      onChange={(e) => setConnCollection(e.target.value)}
                      placeholder="collection-uuid"
                    />
                  </label>
                  <label>
                    Auth Mode
                    <select
                      value={connAuthMode}
                      onChange={(e) =>
                        setConnAuthMode(e.target.value as "none" | "basic_env" | "bearer_env")
                      }
                    >
                      <option value="none">none</option>
                      <option value="bearer_env">bearer_env</option>
                      <option value="basic_env">basic_env</option>
                    </select>
                  </label>
                  {connAuthMode !== "none" && (
                    <label>
                      Secret Env Var Name (NOT raw key)
                      <input
                        type="text"
                        value={connEnvVar}
                        onChange={(e) => setConnEnvVar(e.target.value)}
                        placeholder="TAXII_API_TOKEN"
                      />
                    </label>
                  )}
                  <label>
                    Poll Interval (min)
                    <input
                      type="number"
                      min="15"
                      max="10080"
                      value={connInterval}
                      onChange={(e) => setConnInterval(e.target.value)}
                    />
                  </label>
                </div>
                <div className="action-row">
                  <button type="submit" className="action-btn" disabled={busy}>
                    Add Connection
                  </button>
                </div>
              </form>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Exchange History ({runs.length})</h3>
            {runs.length === 0 ? (
              <p className="muted-line">No STIX/TAXII exchange runs recorded yet.</p>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Direction</th>
                    <th>Status</th>
                    <th>Total</th>
                    <th>Imported</th>
                    <th>Skipped</th>
                    <th>Exported</th>
                    <th>Bundle ID</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr key={r.id}>
                      <td>{r.direction}</td>
                      <td>{r.status}</td>
                      <td>{r.objects_total}</td>
                      <td>{r.objects_imported}</td>
                      <td>{r.objects_skipped}</td>
                      <td>{r.objects_exported}</td>
                      <td>{r.bundle_id ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </section>
  );
}
