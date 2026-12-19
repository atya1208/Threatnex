import { useCallback, useEffect, useRef, useState } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type ProviderId = "dns_doh" | "reverse_dns" | "rdap" | "asn_geo_cymru" | "tls_ct_crtsh";
type EnrichmentStatus =
  | "ok"
  | "no_data"
  | "unsupported"
  | "timeout"
  | "rate_limited"
  | "error"
  | "ssrf_blocked";

interface ProviderCatalogItem {
  id: ProviderId;
  display_name: string;
  supported_ioc_types: string[];
  opsec_mode: string;
  ttl_hours: number;
  zero_key: boolean;
  endpoint_hint: string;
  limitations: string;
}

interface IOCSummaryOption {
  id: string;
  ioc_type: string;
  defanged_value: string;
  network_scope?: string;
}

interface EnrichmentRecord {
  id: string;
  ioc_id: string;
  provider: ProviderId;
  lookup_target: string;
  status: EnrichmentStatus;
  summary: string | null;
  normalized_data: Record<string, unknown>;
  limitations: string | null;
  epistemic_label: string;
  http_status: number | null;
  duration_ms: number;
  queried_at: string;
  expires_at: string | null;
  is_stale: boolean;
  served_from_cache: boolean;
}

interface EnrichmentRun {
  id: string;
  ioc_id: string;
  ioc_type: string | null;
  ioc_defanged_value: string | null;
  providers_requested: string[];
  status: "ok" | "partial" | "unavailable" | "error";
  succeeded_count: number;
  no_data_count: number;
  unsupported_count: number;
  failed_count: number;
  duration_ms: number;
  started_at: string;
  finished_at: string | null;
}

interface IOCEnrichmentDetail {
  ioc_id: string;
  ioc_type: string;
  defanged_value: string;
  latest_by_provider: EnrichmentRecord[];
  history: EnrichmentRecord[];
  has_unavailable_data: boolean;
  data_integrity_notice: string | null;
}

interface EnrichmentViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function readInitialIocIdFromHash(): string {
  const hash = globalThis.location.hash || "";
  const qIndex = hash.indexOf("?");
  if (qIndex === -1) return "";
  const params = new URLSearchParams(hash.slice(qIndex + 1));
  return params.get("ioc") ?? "";
}

function extractApiError(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    if ("detail" in body && typeof body.detail === "string") {
      return body.detail;
    }
    if (
      "error" in body &&
      body.error &&
      typeof body.error === "object" &&
      "message" in body.error &&
      typeof body.error.message === "string"
    ) {
      return body.error.message;
    }
  }
  return `Enrichment request failed (HTTP ${status}).`;
}

function renderNormalizedValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) {
    return value.map((item) => (typeof item === "string" ? item : JSON.stringify(item))).join(", ");
  }
  if (typeof value === "object") {
    return JSON.stringify(value);
  }
  return String(value);
}

export function EnrichmentView({ currentUser, csrfToken }: EnrichmentViewProps) {
  const isMountedRef = useRef(true);
  const canEnrich = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [providers, setProviders] = useState<ProviderCatalogItem[]>([]);
  const [iocs, setIocs] = useState<IOCSummaryOption[]>([]);
  const [selectedIocId, setSelectedIocId] = useState<string>(readInitialIocIdFromHash);
  const [selectedProviders, setSelectedProviders] = useState<ProviderId[]>([]);
  const [forceRefresh, setForceRefresh] = useState(false);

  const [detail, setDetail] = useState<IOCEnrichmentDetail | null>(null);
  const [runs, setRuns] = useState<EnrichmentRun[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    const onHash = () => {
      const id = readInitialIocIdFromHash();
      if (id) setSelectedIocId(id);
    };
    globalThis.addEventListener("hashchange", onHash);
    return () => globalThis.removeEventListener("hashchange", onHash);
  }, []);

  const loadBootstrap = useCallback(async () => {
    if (!currentUser) {
      setProviders([]);
      setIocs([]);
      setRuns([]);
      setDetail(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [provResp, iocResp, runsResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/enrichment/providers`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/iocs?limit=100`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/enrichment/runs?limit=20`, { credentials: "include" }),
      ]);
      if (!provResp.ok) {
        throw new Error(extractApiError(await provResp.json().catch(() => null), provResp.status));
      }
      const provData = (await provResp.json()) as { providers: ProviderCatalogItem[] };
      const iocData = iocResp.ok
        ? ((await iocResp.json()) as { items: IOCSummaryOption[] })
        : { items: [] };
      const runsData = runsResp.ok
        ? ((await runsResp.json()) as { items: EnrichmentRun[] })
        : { items: [] };

      if (!isMountedRef.current) return;
      setProviders(provData.providers);
      setIocs(iocData.items);
      setRuns(runsData.items);
      setSelectedIocId((prev) => {
        if (prev && iocData.items.some((i) => i.id === prev)) return prev;
        return iocData.items[0]?.id ?? prev;
      });
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Unable to load enrichment data.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser]);

  const loadIocDetail = useCallback(
    async (iocId: string) => {
      if (!currentUser || !iocId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/enrichment/iocs/${iocId}`, {
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(extractApiError(body, resp.status));
        }
        if (!isMountedRef.current) return;
        setDetail(body as IOCEnrichmentDetail);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(
          err instanceof Error ? err.message : "Unable to load IOC enrichment details."
        );
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (selectedIocId) {
      void loadIocDetail(selectedIocId);
    }
  }, [selectedIocId, loadIocDetail]);

  const toggleProvider = (id: ProviderId) => {
    setSelectedProviders((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleRunEnrichment = async () => {
    if (!selectedIocId) {
      setErrorMessage("Select an organization IOC first.");
      return;
    }
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run enrichment.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const payload: { providers?: ProviderId[]; force_refresh: boolean } = {
        force_refresh: forceRefresh,
      };
      if (selectedProviders.length > 0) {
        payload.providers = selectedProviders;
      }
      const resp = await globalThis.fetch(`${apiBaseUrl}/enrichment/iocs/${selectedIocId}`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify(payload),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) {
        throw new Error(extractApiError(body, resp.status));
      }
      const data = body as {
        run: EnrichmentRun;
        results: EnrichmentRecord[];
        has_unavailable_data: boolean;
        data_integrity_notice: string | null;
      };
      if (!isMountedRef.current) return;
      const cacheCount = data.results.filter((r) => r.served_from_cache).length;
      setNotice(
        `Enrichment run finished (${data.run.status}): ${data.run.succeeded_count} ok ` +
          `(${cacheCount} cached), ${data.run.no_data_count} no_data, ` +
          `${data.run.unsupported_count} unsupported, ${data.run.failed_count} failed.`
      );
      await Promise.all([loadIocDetail(selectedIocId), loadBootstrap()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Enrichment run failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const selectedIoc = iocs.find((i) => i.id === selectedIocId) ?? null;

  return (
    <section className="status-card" aria-labelledby="enrichment-heading">
      <div className="status-header">
        <div>
          <h2 id="enrichment-heading" className="panel-title">
            IOC Enrichment Engine (M22)
          </h2>
          <p className="panel-subtitle">
            Free zero-API-key passive enrichment (DoH DNS/PTR, RDAP, Team Cymru BGP/ASN, crt.sh
            CT). Non-routable internal IPs are never transmitted externally.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadBootstrap()}
              disabled={loading || busy}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to run passive IOC enrichment.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Enrichment Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="sub-card">
            <h3 className="sub-card-title">Free Zero-Key Provider Catalog</h3>
            <div className="meta-grid" aria-label="Configured enrichment providers">
              {providers.map((p) => (
                <div key={p.id} className="meta-item">
                  <dt>
                    {p.display_name}{" "}
                    <span className="tiny-pill tiny-pill-muted">₹0 / Zero-API-Key</span>
                  </dt>
                  <dd className="revision-meta">
                    <div>
                      <strong>Types:</strong> {p.supported_ioc_types.join(", ")} ·{" "}
                      <strong>TTL:</strong> {p.ttl_hours}h
                    </div>
                    <div>
                      <strong>OPSEC:</strong> {p.opsec_mode}
                    </div>
                    <div>
                      <strong>Limits:</strong> {p.limitations}
                    </div>
                  </dd>
                </div>
              ))}
            </div>
          </div>

          <div className="sub-card auth-form">
            <h3 className="sub-card-title">Run Passive Enrichment</h3>
            <div className="filter-row">
              <label className="form-field">
                <span>Organization IOC</span>
                <select
                  className="filter-input"
                  value={selectedIocId}
                  onChange={(e) => setSelectedIocId(e.target.value)}
                >
                  <option value="">Select an IOC...</option>
                  {iocs.map((ioc) => (
                    <option key={ioc.id} value={ioc.id}>
                      [{ioc.ioc_type}] {ioc.defanged_value}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {selectedIoc && (
              <div className="revision-meta">
                Selected target: <span className="tiny-pill">{selectedIoc.ioc_type}</span>{" "}
                <code className="mono-strong">{selectedIoc.defanged_value}</code>
                {selectedIoc.network_scope && (
                  <>
                    {" "}
                    <span className="tiny-pill tiny-pill-muted">{selectedIoc.network_scope}</span>
                  </>
                )}
              </div>
            )}

            <div className="flag-row" role="group" aria-label="Provider selection">
              {providers.map((p) => (
                <label key={p.id} className="tiny-pill tiny-pill-muted">
                  <input
                    type="checkbox"
                    checked={selectedProviders.includes(p.id)}
                    onChange={() => toggleProvider(p.id)}
                  />{" "}
                  {p.id}
                </label>
              ))}
            </div>

            <div className="action-row">
              <label className="tiny-pill tiny-pill-muted">
                <input
                  type="checkbox"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                />{" "}
                Force refresh (bypass 24h TTL cache)
              </label>
              {canEnrich && (
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleRunEnrichment()}
                  disabled={busy || !selectedIocId}
                >
                  {busy ? "Enriching..." : "Run Enrichment"}
                </button>
              )}
              {selectedIocId && (
                <button
                  type="button"
                  className="action-btn action-btn-secondary"
                  onClick={() => {
                    globalThis.location.hash = `#/risk-assessment?ioc=${encodeURIComponent(selectedIocId)}`;
                  }}
                >
                  Assess Risk
                </button>
              )}
            </div>
          </div>

          {detail && detail.has_unavailable_data && detail.data_integrity_notice && (
            <div className="error-box" role="status" aria-label="Data Integrity Notice">
              <strong>Data Integrity Notice:</strong> {detail.data_integrity_notice}
            </div>
          )}

          {detail && (
            <div className="sub-card">
              <h3 className="sub-card-title">
                Latest Results for <code className="mono-strong">{detail.defanged_value}</code>
              </h3>
              {detail.latest_by_provider.length === 0 ? (
                <p className="muted-line">No enrichment records stored yet for this IOC.</p>
              ) : (
                <ul className="revision-list">
                  {detail.latest_by_provider.map((rec) => (
                    <li key={rec.id} className="revision-item">
                      <div className="revision-top">
                        <span className="tiny-pill">{rec.provider}</span>
                        <span className="tiny-pill tiny-pill-muted">{rec.status}</span>
                        <span className="epistemic-badge epistemic-claim">
                          {rec.epistemic_label}
                        </span>
                        <span className="tiny-pill tiny-pill-muted">
                          {rec.is_stale ? "Stale" : "Fresh"}
                        </span>
                        {rec.served_from_cache && (
                          <span className="tiny-pill tiny-pill-muted">Cached</span>
                        )}
                        <span className="revision-meta">{rec.queried_at}</span>
                      </div>
                      <div className="revision-meta">
                        Target: <code className="mono-strong">{rec.lookup_target}</code>
                        {rec.http_status !== null ? ` · HTTP ${rec.http_status}` : ""} ·{" "}
                        {rec.duration_ms} ms
                      </div>
                      {rec.summary && <p className="revision-desc">{rec.summary}</p>}
                      {Object.keys(rec.normalized_data).length > 0 && (
                        <dl className="compact-dl">
                          {Object.entries(rec.normalized_data).map(([key, val]) => (
                            <div key={key}>
                              <dt>{key}</dt>
                              <dd>
                                <code className="mono-strong">{renderNormalizedValue(val)}</code>
                              </dd>
                            </div>
                          ))}
                        </dl>
                      )}
                      {rec.limitations && (
                        <div className="revision-meta">
                          <strong>Limitations:</strong> {rec.limitations}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div className="sub-card">
            <h3 className="sub-card-title">Recent Enrichment Runs</h3>
            {runs.length === 0 ? (
              <p className="muted-line">No enrichment runs recorded yet.</p>
            ) : (
              <ul className="revision-list">
                {runs.map((run) => (
                  <li key={run.id} className="revision-item">
                    <div className="revision-top">
                      <span className="tiny-pill">{run.status}</span>
                      {run.ioc_defanged_value && (
                        <code className="mono-strong">{run.ioc_defanged_value}</code>
                      )}
                      <span className="tiny-pill tiny-pill-muted">ok: {run.succeeded_count}</span>
                      <span className="tiny-pill tiny-pill-muted">
                        no_data: {run.no_data_count}
                      </span>
                      <span className="tiny-pill tiny-pill-muted">
                        unsupported: {run.unsupported_count}
                      </span>
                      <span className="tiny-pill tiny-pill-muted">failed: {run.failed_count}</span>
                    </div>
                    <div className="revision-meta">
                      Providers: {run.providers_requested.join(", ")} · {run.duration_ms} ms ·{" "}
                      {run.started_at}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}
