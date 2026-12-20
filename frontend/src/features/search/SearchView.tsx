import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { QuickBookmarkButton } from "../bookmarks/QuickBookmarkButton";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type RecordType = "all" | "intel_item" | "certin_advisory";
type SortOrder = "relevance" | "newest" | "oldest";

interface SearchResultItem {
  record_type: "intel_item" | "certin_advisory";
  id: string;
  title: string;
  summary: string | null;
  source_name: string;
  original_url: string;
  region: string;
  category: string;
  threat_type: string;
  severity: string;
  cve_ids: string[];
  published_at: string | null;
  collected_at: string;
  epistemic_label: string;
  relevance_score: number;
  matched_terms: string[];
}

interface SearchFacets {
  by_record_type: Record<string, number>;
  by_region: Record<string, number>;
  by_category: Record<string, number>;
  by_threat_type: Record<string, number>;
  by_severity: Record<string, number>;
}

interface SavedSearch {
  id: string;
  name: string;
  query_text: string | null;
  filters: Record<string, unknown>;
  created_at: string;
}

interface SourceOption {
  id: string;
  name: string;
}

interface SearchViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

function safeExternalUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function renderHighlighted(text: string, terms: string[]): ReactNode {
  const cleanTerms = terms.map((t) => t.trim()).filter((t) => t.length >= 2);
  if (cleanTerms.length === 0) return text;
  const pattern = new RegExp(`(${cleanTerms.map(escapeRegex).join("|")})`, "gi");
  const lowerSet = new Set(cleanTerms.map((t) => t.toLowerCase()));
  const parts = text.split(pattern);
  return parts.map((part, idx) =>
    lowerSet.has(part.toLowerCase()) ? (
      <mark key={`${idx}-${part}`}>{part}</mark>
    ) : (
      <Fragment key={`${idx}-${part}`}>{part}</Fragment>
    )
  );
}

function extractApiError(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    if (
      "error" in body &&
      body.error &&
      typeof body.error === "object" &&
      "message" in body.error &&
      typeof body.error.message === "string"
    ) {
      return body.error.message;
    }
    if ("detail" in body && typeof body.detail === "string") {
      return body.detail;
    }
  }
  return `Search request failed (HTTP ${status}).`;
}

export function SearchView({ currentUser, csrfToken }: SearchViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [results, setResults] = useState<SearchResultItem[]>([]);
  const [total, setTotal] = useState(0);
  const [engine, setEngine] = useState<string>("parameterized_fallback");
  const [facets, setFacets] = useState<SearchFacets>({
    by_record_type: {},
    by_region: {},
    by_category: {},
    by_threat_type: {},
    by_severity: {},
  });
  const [savedSearches, setSavedSearches] = useState<SavedSearch[]>([]);
  const [sources, setSources] = useState<SourceOption[]>([]);

  const [queryText, setQueryText] = useState("");
  const [recordType, setRecordType] = useState<RecordType>("all");
  const [sourceId, setSourceId] = useState("");
  const [region, setRegion] = useState("");
  const [category, setCategory] = useState("");
  const [threatType, setThreatType] = useState("");
  const [severity, setSeverity] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [sort, setSort] = useState<SortOrder>("relevance");
  const [saveName, setSaveName] = useState("");

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadAuxData = useCallback(async () => {
    if (!currentUser) {
      setSavedSearches([]);
      setSources([]);
      return;
    }
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [savedResp, sourcesResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/search/saved`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
        }),
        globalThis.fetch(`${apiBaseUrl}/sources`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
        }),
      ]);
      if (savedResp.ok && isMountedRef.current) {
        const sJson = (await savedResp.json()) as { items: SavedSearch[] };
        setSavedSearches(sJson.items);
      }
      if (sourcesResp.ok && isMountedRef.current) {
        const srcJson = (await sourcesResp.json()) as { items: SourceOption[] };
        setSources(srcJson.items);
      }
    } catch {
      // Auxiliary lists fail softly without masking main search results.
    }
  }, [currentUser]);

  const executeSearch = useCallback(
    async (overrides?: Partial<Record<string, string>>) => {
      if (!currentUser) {
        setResults([]);
        setTotal(0);
        return;
      }
      setLoading(true);
      setErrorMessage(null);
      const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
      const controller = new AbortController();
      const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

      const qVal = overrides?.q ?? queryText;
      const rtVal = overrides?.record_type ?? recordType;
      const srcVal = overrides?.source_id ?? sourceId;
      const regVal = overrides?.region ?? region;
      const catVal = overrides?.category ?? category;
      const ttVal = overrides?.threat_type ?? threatType;
      const sevVal = overrides?.severity ?? severity;
      const dfVal = overrides?.date_from ?? dateFrom;
      const dtVal = overrides?.date_to ?? dateTo;
      const sortVal = overrides?.sort ?? sort;

      try {
        const params = new URLSearchParams();
        if (qVal.trim()) params.set("q", qVal.trim());
        params.set("record_type", rtVal || "all");
        if (srcVal) params.set("source_id", srcVal);
        if (regVal.trim()) params.set("region", regVal.trim().toLowerCase());
        if (catVal) params.set("category", catVal);
        if (ttVal) params.set("threat_type", ttVal);
        if (sevVal) params.set("severity", sevVal);
        if (dfVal) params.set("date_from", `${dfVal}T00:00:00Z`);
        if (dtVal) params.set("date_to", `${dtVal}T23:59:59Z`);
        params.set("sort", sortVal || "relevance");

        const resp = await globalThis.fetch(`${apiBaseUrl}/search?${params}`, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) throw new Error(extractApiError(body, resp.status));
        const data = body as {
          items: SearchResultItem[];
          total: number;
          engine: string;
          facets: SearchFacets;
        };
        if (!isMountedRef.current) return;
        setResults(data.items);
        setTotal(data.total);
        setEngine(data.engine);
        setFacets(data.facets);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(
          err instanceof DOMException && err.name === "AbortError"
            ? "Search request timed out."
            : err instanceof Error
              ? err.message
              : "Unable to execute intelligence search."
        );
      } finally {
        globalThis.clearTimeout(timeoutId);
        if (isMountedRef.current) setLoading(false);
      }
    },
    [currentUser, queryText, recordType, sourceId, region, category, threatType, severity, dateFrom, dateTo, sort]
  );

  useEffect(() => {
    void loadAuxData();
    void executeSearch();
    // Initial load on mount / user change only
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentUser]);

  const handleSearchSubmit = (event: FormEvent) => {
    event.preventDefault();
    void executeSearch();
  };

  const handleReset = () => {
    setQueryText("");
    setRecordType("all");
    setSourceId("");
    setRegion("");
    setCategory("");
    setThreatType("");
    setSeverity("");
    setDateFrom("");
    setDateTo("");
    setSort("relevance");
    void executeSearch({
      q: "",
      record_type: "all",
      source_id: "",
      region: "",
      category: "",
      threat_type: "",
      severity: "",
      date_from: "",
      date_to: "",
      sort: "relevance",
    });
  };

  const handleSaveSearch = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to save searches.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/search/saved`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          name: saveName,
          query_text: queryText.trim() || null,
          filters: {
            record_type: recordType,
            source_id: sourceId || undefined,
            region: region.trim() || undefined,
            category: category || undefined,
            threat_type: threatType || undefined,
            severity: severity || undefined,
            date_from: dateFrom || undefined,
            date_to: dateTo || undefined,
            sort,
          },
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setSaveName("");
      setNotice("Saved search preset created.");
      await loadAuxData();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save search.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleDeleteSaved = async (id: string) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to delete saved searches.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/search/saved/${id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Saved search deleted.");
      await loadAuxData();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete saved search.");
    }
  };

  const applySaved = (saved: SavedSearch) => {
    const f = saved.filters || {};
    const nextQ = saved.query_text ?? "";
    const nextRT = (typeof f.record_type === "string" ? f.record_type : "all") as RecordType;
    const nextSrc = typeof f.source_id === "string" ? f.source_id : "";
    const nextReg = typeof f.region === "string" ? f.region : "";
    const nextCat = typeof f.category === "string" ? f.category : "";
    const nextTT = typeof f.threat_type === "string" ? f.threat_type : "";
    const nextSev = typeof f.severity === "string" ? f.severity : "";
    const nextDF = typeof f.date_from === "string" ? f.date_from : "";
    const nextDT = typeof f.date_to === "string" ? f.date_to : "";
    const nextSort = (typeof f.sort === "string" ? f.sort : "relevance") as SortOrder;

    setQueryText(nextQ);
    setRecordType(nextRT);
    setSourceId(nextSrc);
    setRegion(nextReg);
    setCategory(nextCat);
    setThreatType(nextTT);
    setSeverity(nextSev);
    setDateFrom(nextDF);
    setDateTo(nextDT);
    setSort(nextSort);
    void executeSearch({
      q: nextQ,
      record_type: nextRT,
      source_id: nextSrc,
      region: nextReg,
      category: nextCat,
      threat_type: nextTT,
      severity: nextSev,
      date_from: nextDF,
      date_to: nextDT,
      sort: nextSort,
    });
  };

  return (
    <section className="status-card" aria-labelledby="search-heading">
      <div className="status-header">
        <div>
          <h2 id="search-heading" className="panel-title">
            Intelligence Search Engine (M15)
          </h2>
          <p className="panel-subtitle">
            Unified PostgreSQL full-text search across global intelligence items and CERT-In
            advisories with safe token highlighting and org-private saved searches.
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            <button
              type="button"
              className="action-btn action-btn-secondary action-btn-compact"
              onClick={() => {
                const qParam = queryText.trim()
                  ? `?q=${encodeURIComponent(queryText.trim())}`
                  : "";
                globalThis.location.hash = `#/recommendations${qParam}`;
              }}
            >
              Explore Topic Recommendations
            </button>
            <span className="tiny-pill tiny-pill-muted">
              {total} result(s) · {engine}
            </span>
          </div>
        )}
      </div>

      {!currentUser && <p className="muted-line">Sign in to search intelligence records.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Search Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <form className="sub-card auth-form" onSubmit={handleSearchSubmit}>
            <div className="form-grid">
              <label className="form-field form-field-wide">
                <span>Search Query (keyword, phrase, or CVE)</span>
                <input
                  type="text"
                  className="filter-input"
                  value={queryText}
                  onChange={(e) => setQueryText(e.target.value)}
                  placeholder="ransomware, CVE-2026-1234, Apache..."
                />
              </label>

              <label className="form-field">
                <span>Record Type</span>
                <select
                  className="filter-input"
                  value={recordType}
                  onChange={(e) => setRecordType(e.target.value as RecordType)}
                >
                  <option value="all">All records</option>
                  <option value="intel_item">Intel Item</option>
                  <option value="certin_advisory">CERT-In Advisory</option>
                </select>
              </label>

              <label className="form-field">
                <span>Source</span>
                <select
                  className="filter-input"
                  value={sourceId}
                  onChange={(e) => setSourceId(e.target.value)}
                >
                  <option value="">All sources</option>
                  {sources.map((src) => (
                    <option key={src.id} value={src.id}>
                      {src.name}
                    </option>
                  ))}
                </select>
              </label>

              <label className="form-field">
                <span>Region</span>
                <input
                  type="text"
                  className="filter-input"
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder="global, india..."
                />
              </label>

              <label className="form-field">
                <span>Category</span>
                <select
                  className="filter-input"
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                >
                  <option value="">All categories</option>
                  <option value="cert_advisory">cert_advisory</option>
                  <option value="news">news</option>
                  <option value="vulnerability">vulnerability</option>
                  <option value="threat_research">threat_research</option>
                  <option value="ioc_feed">ioc_feed</option>
                </select>
              </label>

              <label className="form-field">
                <span>Threat Type</span>
                <select
                  className="filter-input"
                  value={threatType}
                  onChange={(e) => setThreatType(e.target.value)}
                >
                  <option value="">All threat types</option>
                  <option value="ransomware">ransomware</option>
                  <option value="apt">apt</option>
                  <option value="vulnerability">vulnerability</option>
                  <option value="phishing">phishing</option>
                  <option value="malware">malware</option>
                  <option value="supply_chain">supply_chain</option>
                  <option value="advisory">advisory</option>
                  <option value="general">general</option>
                </select>
              </label>

              <label className="form-field">
                <span>Severity</span>
                <select
                  className="filter-input"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                >
                  <option value="">All severities</option>
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                  <option value="info">info</option>
                  <option value="unknown">unknown</option>
                </select>
              </label>

              <label className="form-field">
                <span>Date From</span>
                <input
                  type="date"
                  className="filter-input"
                  value={dateFrom}
                  onChange={(e) => setDateFrom(e.target.value)}
                />
              </label>

              <label className="form-field">
                <span>Date To</span>
                <input
                  type="date"
                  className="filter-input"
                  value={dateTo}
                  onChange={(e) => setDateTo(e.target.value)}
                />
              </label>

              <label className="form-field">
                <span>Sort</span>
                <select
                  className="filter-input"
                  value={sort}
                  onChange={(e) => setSort(e.target.value as SortOrder)}
                >
                  <option value="relevance">relevance</option>
                  <option value="newest">newest</option>
                  <option value="oldest">oldest</option>
                </select>
              </label>
            </div>

            <div className="action-row">
              <button type="submit" className="action-btn" disabled={loading}>
                {loading ? "Searching..." : "Search Intelligence"}
              </button>
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={handleReset}
              >
                Reset Filters
              </button>
            </div>
          </form>

          <div className="flag-row" aria-label="Search facets">
            {Object.entries(facets.by_record_type).map(([k, v]) => (
              <span key={`rt-${k}`} className="tiny-pill tiny-pill-muted">
                {k === "certin_advisory" ? "CERT-In Advisory" : "Intel Item"}: {v}
              </span>
            ))}
            {Object.entries(facets.by_severity).map(([k, v]) => (
              <span key={`sev-${k}`} className="tiny-pill">
                {k}: {v}
              </span>
            ))}
          </div>

          <div className="summary-split">
            <div className="sub-card">
              <h3 className="sub-card-title">Unified Search Results</h3>
              {loading && results.length === 0 ? (
                <p className="muted-line">Searching intelligence records...</p>
              ) : results.length === 0 ? (
                <p className="muted-line">No records match the current search query and filters.</p>
              ) : (
                <ul className="revision-list">
                  {results.map((item) => {
                    const href = safeExternalUrl(item.original_url);
                    return (
                      <li key={`${item.record_type}-${item.id}`} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">
                            {item.record_type === "certin_advisory"
                              ? "CERT-In Advisory"
                              : "Intel Item"}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">{item.severity}</span>
                          <span className="epistemic-badge epistemic-claim">
                            {item.epistemic_label}
                          </span>
                        </div>
                        <div>
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="mono-strong"
                            >
                              {renderHighlighted(item.title, item.matched_terms)}
                            </a>
                          ) : (
                            <span className="mono-strong">
                              {renderHighlighted(item.title, item.matched_terms)}
                            </span>
                          )}
                        </div>
                        {item.summary && (
                          <p className="revision-desc">
                            {renderHighlighted(item.summary, item.matched_terms)}
                          </p>
                        )}
                        <div className="flag-row">
                          <span className="tiny-pill tiny-pill-muted">{item.source_name}</span>
                          <span className="tiny-pill tiny-pill-muted">{item.region}</span>
                          {item.cve_ids.map((cve) => (
                            <span key={cve} className="tiny-pill">
                              {cve}
                            </span>
                          ))}
                        </div>
                        <div className="revision-meta">
                          Published: {item.published_at ?? "Not provided"} · Collected:{" "}
                          {item.collected_at}
                        </div>
                        <div className="action-row">
                          <QuickBookmarkButton
                            recordType={item.record_type}
                            recordId={item.id}
                            csrfToken={csrfToken}
                            canManage={canManage}
                          />
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="sub-card">
              <h3 className="sub-card-title">Saved Searches (Org-Private)</h3>
              {canManage && (
                <form className="auth-form" onSubmit={(e) => void handleSaveSearch(e)}>
                  <label className="form-field">
                    <span>Preset Name</span>
                    <input
                      type="text"
                      className="filter-input"
                      value={saveName}
                      onChange={(e) => setSaveName(e.target.value)}
                      placeholder="Critical India CVEs"
                      required
                    />
                  </label>
                  <button type="submit" className="action-btn" disabled={saving}>
                    Save Current Search
                  </button>
                </form>
              )}

              {savedSearches.length === 0 ? (
                <p className="muted-line">No saved searches yet.</p>
              ) : (
                <ul className="revision-list">
                  {savedSearches.map((saved) => (
                    <li key={saved.id} className="revision-item">
                      <div className="revision-top">
                        <span className="mono-strong">{saved.name}</span>
                      </div>
                      {saved.query_text && (
                        <span className="revision-meta">Query: {saved.query_text}</span>
                      )}
                      <div className="action-row">
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => applySaved(saved)}
                        >
                          Apply
                        </button>
                        {canManage && (
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => void handleDeleteSaved(saved.id)}
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
