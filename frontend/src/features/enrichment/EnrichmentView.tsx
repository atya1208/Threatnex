import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { IconClose } from "../../components/ui/Icons";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";
import {
  getSupportedEngines,
  type ProviderRegistryEntry,
} from "./engineMatrix";
import { IntegrationsOverviewPanel } from "./IntegrationsOverviewPanel";

type ProviderId = "dns_doh" | "reverse_dns" | "rdap" | "asn_geo_cymru" | "tls_ct_crtsh";
type EnrichmentTab = "search" | "history" | "providers";
type TlpLevel = "tlp_clear" | "tlp_green" | "tlp_amber" | "tlp_red";

type EnrichmentStatus =
  | "ok"
  | "no_data"
  | "unsupported"
  | "timeout"
  | "rate_limited"
  | "quota_exhausted"
  | "provider_error"
  | "partial"
  | "error"
  | "ssrf_blocked";

interface ProviderConfigItem {
  adapter_key: string;
  display_name: string;
  category: string;
  group: string;
  official_endpoint: string;
  auth_mode: string;
  secret_env_var_name: string | null;
  secret_configured: boolean;
  is_enabled: boolean;
  timeout_seconds: number;
  max_retries: number;
  quota_per_minute: number | null;
  quota_per_day: number | null;
  daily_requests_used: number;
  quota_remaining: number | null;
  terms_url: string | null;
  privacy_classification: string;
  limitations: string | null;
  last_health_status: string;
}

interface ProviderHealthSummary {
  total_providers: number;
  enabled_count: number;
  healthy_count: number;
  degraded_or_rate_limited: number;
  disabled_count: number;
  missing_key_count: number;
}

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

function statusLabel(status: "configured" | "pivot_only" | "disabled"): string {
  if (status === "configured") return "Configured";
  if (status === "disabled") return "Disabled";
  return "Pivot Only";
}

export function EnrichmentView({ currentUser, csrfToken }: EnrichmentViewProps) {
  const isMountedRef = useRef(true);
  const canEnrich = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";

  const [activeTab, setActiveTab] = useState<EnrichmentTab>("search");
  const [indicator, setIndicator] = useState("");
  const [tlp, setTlp] = useState<TlpLevel>("tlp_amber");
  const [forceRefresh, setForceRefresh] = useState(false);

  const [providers, setProviders] = useState<ProviderCatalogItem[]>([]);
  const [osintEngines, setOsintEngines] = useState<OsintEngineMeta[]>([]);
  const [catalogConfigs, setCatalogConfigs] = useState<ProviderConfigItem[]>([]);
  const [healthSummary, setHealthSummary] = useState<ProviderHealthSummary | null>(null);
  const [iocs, setIocs] = useState<IOCSummaryOption[]>([]);
  const [selectedIocId, setSelectedIocId] = useState<string>(readInitialIocIdFromHash);

  const [osintResult, setOsintResult] = useState<OsintSearchResponse | null>(null);
  const [detail, setDetail] = useState<IOCEnrichmentDetail | null>(null);
  const [runs, setRuns] = useState<EnrichmentRun[]>([]);
  const [selectedRun, setSelectedRun] = useState<EnrichmentRun | null>(null);

  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isTlpRed = tlp === "tlp_red";

  const registryEntries = useMemo<ProviderRegistryEntry[]>(() => {
    const map = new Map<string, ProviderRegistryEntry>();
    for (const eng of osintEngines) {
      map.set(eng.id.toLowerCase(), {
        id: eng.id,
        name: eng.display_name,
        tier: "free_key_community",
        enabled: true,
        configured: eng.configured,
      });
    }
    for (const cfg of catalogConfigs) {
      const existing = map.get(cfg.adapter_key.toLowerCase());
      map.set(cfg.adapter_key.toLowerCase(), {
        id: cfg.adapter_key,
        name: cfg.display_name,
        tier: cfg.auth_mode === "none" ? "zero_key_active" : "free_key_community",
        enabled: cfg.is_enabled,
        configured: existing?.configured ?? (cfg.secret_configured || cfg.auth_mode === "none"),
        health: cfg.last_health_status,
      });
    }
    return Array.from(map.values());
  }, [osintEngines, catalogConfigs]);

  const supported = useMemo(
    () =>
      getSupportedEngines(
        indicator,
        registryEntries,
        (osintResult?.results ?? []).map((r) => ({
          engine: r.provider,
          status: r.status,
          verdict: r.verdict,
          matches: r.malicious_count ?? undefined,
          summary: r.summary,
          pivotUrl: r.pivot_url ?? undefined,
        }))
      ),
    [indicator, registryEntries, osintResult]
  );

  const normalizedInput = supported.normalizedIoc;
  const detectedType = supported.iocType;
  const allSupportedEngines = useMemo(
    () => [
      ...supported.engines.passive,
      ...supported.engines.configuredApis,
      ...supported.engines.externalPivots,
    ],
    [supported]
  );
  const filteredEngines = allSupportedEngines;

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedRun) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelectedRun(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedRun]);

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
      setOsintEngines([]);
      setIocs([]);
      setRuns([]);
      setDetail(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [provResp, iocResp, runsResp, catResp, healthResp, osintResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/enrichment/providers`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/iocs?limit=100`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/enrichment/runs?limit=20`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/enrichment/catalog`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/enrichment/health`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/enrichment/osint-engines`, { credentials: "include" }),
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
      const catData = catResp.ok
        ? ((await catResp.json()) as { items?: ProviderConfigItem[] })
        : { items: [] };
      const healthData = healthResp.ok
        ? ((await healthResp.json()) as Partial<ProviderHealthSummary>)
        : null;
      const osintData = osintResp.ok
        ? ((await osintResp.json()) as { engines?: OsintEngineMeta[] })
        : { engines: [] };

      if (!isMountedRef.current) return;
      setProviders(provData.providers ?? []);
      setIocs(iocData.items ?? []);
      setRuns(runsData.items ?? []);
      setCatalogConfigs(Array.isArray(catData.items) ? catData.items : []);
      setOsintEngines(Array.isArray(osintData.engines) ? osintData.engines : []);
      setHealthSummary(
        healthData && typeof healthData.total_providers === "number"
          ? (healthData as ProviderHealthSummary)
          : null
      );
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
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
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
    } else {
      setDetail(null);
    }
  }, [selectedIocId, loadIocDetail]);

  const handlePickSavedIoc = (iocId: string) => {
    setSelectedIocId(iocId);
    const chosen = iocs.find((item) => item.id === iocId);
    if (chosen) {
      setIndicator(chosen.defanged_value);
    }
  };

  const handleUnifiedEnrich = async () => {
    if (isTlpRed) {
      setErrorMessage("TLP:RED active — external lookups and pivots are blocked.");
      return;
    }
    if (!normalizedInput) {
      setErrorMessage("Enter an indicator or pick a saved IOC first.");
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
      const osintResp = await globalThis.fetch(`${apiBaseUrl}/enrichment/osint-search`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          indicator: normalizedInput,
          tlp,
          force_refresh: forceRefresh,
        }),
      });
      const osintBody = await osintResp.json().catch(() => null);
      if (!osintResp.ok) throw new Error(extractApiError(osintBody, osintResp.status));
      if (!isMountedRef.current) return;
      setOsintResult(osintBody as OsintSearchResponse);

      if (selectedIocId && canEnrich) {
        const passResp = await globalThis.fetch(`${apiBaseUrl}/enrichment/iocs/${selectedIocId}`, {
          method: "POST",
          credentials: "include",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          body: JSON.stringify({
            force_refresh: forceRefresh,
            confirm_public_lookup: false,
          }),
        });
        if (passResp.ok) {
          await loadIocDetail(selectedIocId);
        }
      }
      setNotice(`Completed lookup for ${normalizedInput}.`);
      await loadBootstrap();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Enrichment request failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleSaveToIocManager = async () => {
    if (!normalizedInput || !csrfToken || !canEnrich) return;
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const iocType = osintResult?.ioc_type ?? detectedType;
      const resp = await globalThis.fetch(`${apiBaseUrl}/iocs`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({
          ioc_type: iocType,
          value: osintResult?.normalized_value ?? normalizedInput,
          source_name: "enrichment-workspace",
          classification: tlp,
          on_duplicate: "merge_sighting",
        }),
      });
      if (!resp.ok) {
        const b = await resp.json().catch(() => null);
        throw new Error(extractApiError(b, resp.status));
      }
      if (isMountedRef.current) setNotice(`Saved ${normalizedInput} to IOC Manager.`);
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(err instanceof Error ? err.message : "Failed to save IOC.");
      }
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleToggleCatalogProvider = async (cfg: ProviderConfigItem) => {
    if (!csrfToken) return;
    setBusy(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/enrichment/catalog/${encodeURIComponent(cfg.adapter_key)}`,
        {
          method: "PATCH",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          credentials: "include",
          body: JSON.stringify({ is_enabled: !cfg.is_enabled }),
        }
      );
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(`${cfg.display_name} ${!cfg.is_enabled ? "enabled" : "disabled"}.`);
      await loadBootstrap();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update provider.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const visibleOsintResults = useMemo(() => {
    if (!osintResult) return [];
    const allowedIds = new Set(filteredEngines.map((e) => e.id));
    return osintResult.results.filter(
      (r) =>
        r.status !== "unsupported" &&
        r.status !== "optional_stub" &&
        (detectedType === "unknown" || allowedIds.has(r.provider))
    );
  }, [osintResult, filteredEngines, detectedType]);

  return (
    <section className="status-card" aria-labelledby="enrichment-heading">
      <div className="status-header">
        <div>
          <h2 id="enrichment-heading" className="panel-title">
            IOC Enrichment Workbench (M22)
          </h2>
          <p className="panel-subtitle">
            Investigate indicators across supported OSINT and passive providers.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            <button
              type="button"
              className="btn-neon btn-neon-cyan"
              onClick={() => void loadBootstrap()}
              disabled={loading || busy}
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to run IOC enrichment.</p>}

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
          <div className="feeds-tabs" role="tablist" aria-label="Enrichment workspace tabs">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "search"}
              className={`about-tab-btn ${activeTab === "search" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("search")}
            >
              Enrich &amp; Search
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "history"}
              className={`about-tab-btn ${activeTab === "history" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("history")}
            >
              Run History <span className="tiny-pill tiny-pill-muted">{runs.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "providers"}
              className={`about-tab-btn ${activeTab === "providers" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("providers")}
            >
              Providers &amp; Keys{" "}
              <span className="tiny-pill tiny-pill-muted">
                {catalogConfigs.length || providers.length}
              </span>
            </button>
          </div>

          {/* TAB 1: Enrich & Search (Default) */}
          {activeTab === "search" && (
            <div className="about-stack">
              <div className="sub-card">
                <div className="feeds-filter-bar" style={{ border: "none", padding: 0, background: "transparent" }}>
                  <label className="form-field" style={{ flex: "1 1 240px" }}>
                    <span>Indicator (IP, Domain, URL, Hash, Email)</span>
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="e.g. 93[.]184[.]216[.]34 or SHA-256..."
                      value={indicator}
                      onChange={(e) => setIndicator(e.target.value)}
                    />
                  </label>
                  <label className="form-field" style={{ flex: "0 1 220px" }}>
                    <span>Pick Saved IOC</span>
                    <select
                      className="filter-input"
                      aria-label="Pick Saved IOC"
                      value={selectedIocId}
                      onChange={(e) => handlePickSavedIoc(e.target.value)}
                    >
                      <option value="">Select saved IOC...</option>
                      {iocs.map((ioc) => (
                        <option key={ioc.id} value={ioc.id}>
                          [{ioc.ioc_type}] {ioc.defanged_value}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="form-field" style={{ flex: "0 1 150px" }}>
                    <span>TLP</span>
                    <select
                      className="filter-input"
                      aria-label="TLP classification"
                      value={tlp}
                      onChange={(e) => setTlp(e.target.value as TlpLevel)}
                    >
                      <option value="tlp_clear">CLEAR</option>
                      <option value="tlp_green">GREEN</option>
                      <option value="tlp_amber">AMBER</option>
                      <option value="tlp_red">RED</option>
                    </select>
                  </label>
                  <button
                    type="button"
                    className="btn-neon btn-neon-violet"
                    disabled={busy || !normalizedInput || isTlpRed}
                    onClick={() => void handleUnifiedEnrich()}
                  >
                    {busy ? "Enriching..." : "Enrich & Search"}
                  </button>
                </div>

                <div className="flag-row" style={{ alignItems: "center" }}>
                  <span className="tiny-pill" aria-label="Detected IOC type">
                    Type: {detectedType}
                  </span>
                  <label className="tiny-pill tiny-pill-muted">
                    <input
                      type="checkbox"
                      checked={forceRefresh}
                      onChange={(e) => setForceRefresh(e.target.checked)}
                    />{" "}
                    Force refresh
                  </label>
                  {isTlpRed && (
                    <span className="cti-badge tlp-red">
                      TLP:RED — External lookups &amp; pivots blocked
                    </span>
                  )}
                </div>

                <div className="flag-row" aria-label="Supported engine chips">
                  {filteredEngines.map((eng) => (
                    <span
                      key={eng.id}
                      className={`tiny-pill ${eng.status === "configured" ? "" : "tiny-pill-muted"}`}
                    >
                      {eng.label}: {statusLabel(eng.status)}
                    </span>
                  ))}
                </div>
              </div>

              {(normalizedInput || osintResult) && (
                <div className="sub-card">
                  <div className="sub-card-header">
                    <div className="flag-row" style={{ alignItems: "center" }}>
                      <code className="mono-strong">
                        {osintResult?.defanged_value ?? indicator}
                      </code>
                      <span className="tiny-pill tiny-pill-muted">
                        {detectedType.toUpperCase()}
                      </span>
                    </div>
                    <div className="action-row">
                      {canEnrich && (
                        <button
                          type="button"
                          className="btn-neon btn-neon-emerald"
                          disabled={busy || !normalizedInput}
                          onClick={() => void handleSaveToIocManager()}
                        >
                          Save to IOC Manager
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn-neon btn-neon-amber"
                        onClick={() => {
                          globalThis.location.hash = "#/hunting-room";
                        }}
                      >
                        Send to Hunt
                      </button>
                    </div>
                  </div>

                  {/* Compact external pivot buttons (blocked when TLP:RED) */}
                  <div className="flag-row" aria-label="External pivot links">
                    {filteredEngines
                      .filter((eng) => eng.buildPivotUrl)
                      .map((eng) => {
                        const url = isTlpRed ? null : eng.pivotUrl;
                        if (!url) {
                          return (
                            <button
                              key={eng.id}
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              disabled
                              title={isTlpRed ? "Blocked under TLP:RED" : "Unsupported for IOC type"}
                            >
                              {eng.shortLabel}
                            </button>
                          );
                        }
                        return (
                          <a
                            key={eng.id}
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="action-btn action-btn-secondary action-btn-compact"
                          >
                            {eng.shortLabel} ↗
                          </a>
                        );
                      })}
                  </div>
                </div>
              )}

              {visibleOsintResults.length > 0 && (
                <div className="sub-card">
                  <h3 className="sub-card-title">OSINT Search Results</h3>
                  <div className="table-scroll">
                    <table className="schema-table" style={{ fontSize: "12.5px" }}>
                      <thead>
                        <tr>
                          <th>Engine</th>
                          <th>Status</th>
                          <th>Verdict</th>
                          <th>Matches</th>
                          <th>Summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleOsintResults.map((r) => (
                          <tr key={r.provider}>
                            <td>
                              {r.display_name}
                              {r.cached && (
                                <span
                                  className="tiny-pill tiny-pill-muted"
                                  style={{ marginLeft: "6px" }}
                                >
                                  Cached
                                </span>
                              )}
                            </td>
                            <td>{r.status}</td>
                            <td>{r.verdict}</td>
                            <td className="mono-strong">{r.malicious_count ?? "—"}</td>
                            <td>{r.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {detail && detail.latest_by_provider.length > 0 && (
                <div className="sub-card">
                  <h3 className="sub-card-title">
                    Passive Results for{" "}
                    <code className="mono-strong">{detail.defanged_value}</code>
                  </h3>
                  <ul className="revision-list">
                    {detail.latest_by_provider.map((rec) => (
                      <li key={rec.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">{rec.provider}</span>
                          <span className="tiny-pill tiny-pill-muted">{rec.status}</span>
                          <span className="tiny-pill tiny-pill-muted">
                            {rec.is_stale ? "Stale" : "Fresh"}
                          </span>
                          <span className="revision-meta">{rec.queried_at}</span>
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
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: Run History */}
          {activeTab === "history" && (
            <div className="sub-card">
              <h3 className="sub-card-title">Recent Enrichment Runs</h3>
              {runs.length === 0 ? (
                <p className="muted-line">No enrichment runs recorded yet.</p>
              ) : (
                <div className="table-scroll">
                  <table className="schema-table" style={{ fontSize: "12.5px" }}>
                    <thead>
                      <tr>
                        <th>Status</th>
                        <th>IOC</th>
                        <th>Providers</th>
                        <th>Counts</th>
                        <th>Duration</th>
                        <th>Started</th>
                      </tr>
                    </thead>
                    <tbody>
                      {runs.map((run) => (
                        <tr
                          key={run.id}
                          style={{ cursor: "pointer" }}
                          onClick={() => setSelectedRun(run)}
                        >
                          <td>
                            <span className="tiny-pill">{run.status}</span>
                          </td>
                          <td>
                            <code className="mono-strong">{run.ioc_defanged_value ?? run.ioc_id}</code>
                          </td>
                          <td>{run.providers_requested.join(", ")}</td>
                          <td className="mono-strong">
                            ok:{run.succeeded_count} / nd:{run.no_data_count} / fail:{run.failed_count}
                          </td>
                          <td className="mono-strong">{run.duration_ms} ms</td>
                          <td className="revision-meta">{run.started_at}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* TAB 3: Providers & Keys */}
          {activeTab === "providers" && (
            <div className="about-stack">
              {healthSummary && (
                <div className="meta-grid" aria-label="Provider health telemetry">
                  <div className="meta-item"><dt>Enabled</dt><dd>{healthSummary.enabled_count}</dd></div>
                  <div className="meta-item"><dt>Healthy</dt><dd>{healthSummary.healthy_count}</dd></div>
                  <div className="meta-item"><dt>Degraded</dt><dd>{healthSummary.degraded_or_rate_limited}</dd></div>
                  <div className="meta-item"><dt>Missing Key</dt><dd>{healthSummary.missing_key_count}</dd></div>
                  <div className="meta-item"><dt>Disabled</dt><dd>{healthSummary.disabled_count}</dd></div>
                </div>
              )}

              <div className="sub-card">
                <h3 className="sub-card-title">Zero-Key Passive Catalog</h3>
                <div className="meta-grid" aria-label="Configured enrichment providers">
                  {providers.map((p) => (
                    <div key={p.id} className="meta-item">
                      <dt>
                        {p.display_name}{" "}
                        <span className="tiny-pill tiny-pill-muted">Zero-Key</span>
                      </dt>
                      <dd className="revision-meta">
                        Types: {p.supported_ioc_types.join(", ")} · TTL: {p.ttl_hours}h
                      </dd>
                    </div>
                  ))}
                </div>
              </div>

              {catalogConfigs.length > 0 && (
                <div className="sub-card" aria-label="Provider-Adapter Registry">
                  <h3 className="sub-card-title">Provider-Adapter Registry (P5)</h3>
                  <ul className="revision-list">
                    {catalogConfigs.map((cfg) => (
                      <li key={cfg.adapter_key} className="revision-item">
                        <div className="revision-top">
                          <strong>{cfg.display_name}</strong>
                          <span className="tiny-pill">{cfg.group}</span>
                          <span className="tiny-pill tiny-pill-muted">
                            {cfg.is_enabled
                              ? cfg.secret_configured || cfg.auth_mode === "none"
                                ? "Configured"
                                : "Pivot Only"
                              : "Disabled"}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">
                            health: {cfg.last_health_status}
                          </span>
                          {isAdmin && (
                            <button
                              type="button"
                              className="action-btn action-btn-secondary action-btn-compact"
                              disabled={busy}
                              onClick={() => void handleToggleCatalogProvider(cfg)}
                            >
                              {cfg.is_enabled ? "Disable" : "Enable"}
                            </button>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <IntegrationsOverviewPanel
                role={
                  currentUser?.role === "admin" || currentUser?.role === "analyst"
                    ? currentUser.role
                    : "viewer"
                }
              />
            </div>
          )}
        </>
      )}

      {selectedRun && (
        <div
          className="slide-drawer-backdrop"
          onClick={() => setSelectedRun(null)}
          role="presentation"
        >
          <aside
            className="slide-drawer-panel bento-drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Enrichment run payload drawer"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="status-header">
              <h3 className="sub-card-title">Run Details</h3>
              <button
                type="button"
                className="action-btn action-btn-secondary action-btn-compact"
                onClick={() => setSelectedRun(null)}
                aria-label="Close run drawer"
              >
                <IconClose size={14} />
                Close
              </button>
            </div>
            <dl className="compact-dl">
              <div><dt>Status</dt><dd>{selectedRun.status}</dd></div>
              <div><dt>IOC</dt><dd>{selectedRun.ioc_defanged_value ?? selectedRun.ioc_id}</dd></div>
              <div><dt>Providers</dt><dd>{selectedRun.providers_requested.join(", ")}</dd></div>
              <div><dt>Succeeded</dt><dd>{selectedRun.succeeded_count}</dd></div>
              <div><dt>No Data</dt><dd>{selectedRun.no_data_count}</dd></div>
              <div><dt>Unsupported</dt><dd>{selectedRun.unsupported_count}</dd></div>
              <div><dt>Failed</dt><dd>{selectedRun.failed_count}</dd></div>
              <div><dt>Duration</dt><dd>{selectedRun.duration_ms} ms</dd></div>
              <div><dt>Started</dt><dd>{selectedRun.started_at}</dd></div>
              <div><dt>Finished</dt><dd>{selectedRun.finished_at ?? "—"}</dd></div>
            </dl>
          </aside>
        </div>
      )}
    </section>
  );
}
