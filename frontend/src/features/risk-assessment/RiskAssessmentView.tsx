import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type RiskBand = "critical" | "high" | "medium" | "low" | "unknown";
type ReputationProvider =
  | "internal_intel_sightings"
  | "certin_crossref"
  | "enrichment_signals"
  | "public_blocklist_note"
  | "manual_provider_report";
type ReputationVerdict = "malicious" | "suspicious" | "benign" | "unknown" | "unavailable";

interface IOCSummaryOption {
  id: string;
  ioc_type: string;
  defanged_value: string;
  status?: string;
}

interface RiskSignalItem {
  code: string;
  label: string;
  direction: "increase" | "decrease" | "context";
  weight: number;
  evidence: string;
  source: string;
  epistemic_label: string;
}

interface RiskAssessment {
  id: string;
  ioc_id: string;
  assessment_version: string;
  risk_band: RiskBand;
  risk_score: number | null;
  confidence: number;
  data_completeness: "complete" | "partial" | "insufficient";
  epistemic_label: string;
  signals: RiskSignalItem[];
  limitations: string[];
  missing_evidence_count: number;
  explanation_summary: string;
  assessed_at: string;
}

interface ReputationResult {
  id: string;
  ioc_id: string;
  provider: ReputationProvider;
  verdict: ReputationVerdict;
  provider_score: number | null;
  confidence: number;
  source_reference_url: string | null;
  evidence_summary: string | null;
  limitations: string | null;
  epistemic_label: string;
  checked_at: string;
  expires_at: string | null;
  is_stale: boolean;
}

interface RiskSummary {
  total_iocs: number;
  assessed_iocs: number;
  unassessed_iocs: number;
  by_risk_band: Record<string, number>;
  by_data_completeness: Record<string, number>;
}

interface IOCRiskDetail {
  ioc_id: string;
  ioc_type: string;
  defanged_value: string;
  latest_assessment: RiskAssessment | null;
  assessment_history: RiskAssessment[];
  reputation_results: ReputationResult[];
  data_limitations_notice: string;
}

interface RiskAssessmentViewProps {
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

function safeExternalUrl(raw: string | null): string | null {
  if (!raw) return null;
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
  return `Risk assessment request failed (HTTP ${status}).`;
}

export function RiskAssessmentView({ currentUser, csrfToken }: RiskAssessmentViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [summary, setSummary] = useState<RiskSummary | null>(null);
  const [iocs, setIocs] = useState<IOCSummaryOption[]>([]);
  const [selectedIocId, setSelectedIocId] = useState<string>(readInitialIocIdFromHash);
  const [detail, setDetail] = useState<IOCRiskDetail | null>(null);

  // Record reputation form
  const [repProvider, setRepProvider] = useState<ReputationProvider>("manual_provider_report");
  const [repVerdict, setRepVerdict] = useState<ReputationVerdict>("suspicious");
  const [repScore, setRepScore] = useState("");
  const [repConfidence, setRepConfidence] = useState("65");
  const [repRefUrl, setRepRefUrl] = useState("");
  const [repSummary, setRepSummary] = useState("");
  const [repLimitations, setRepLimitations] = useState("");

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
      setSummary(null);
      setIocs([]);
      setDetail(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const [sumResp, iocResp] = await Promise.all([
        globalThis.fetch(`${apiBaseUrl}/risk-assessment/summary`, { credentials: "include" }),
        globalThis.fetch(`${apiBaseUrl}/iocs?limit=100`, { credentials: "include" }),
      ]);
      if (!sumResp.ok) {
        throw new Error(extractApiError(await sumResp.json().catch(() => null), sumResp.status));
      }
      const sumData = (await sumResp.json()) as RiskSummary;
      const iocData = iocResp.ok
        ? ((await iocResp.json()) as { items: IOCSummaryOption[] })
        : { items: [] };
      if (!isMountedRef.current) return;
      setSummary(sumData);
      setIocs(iocData.items);
      setSelectedIocId((prev) => {
        if (prev && iocData.items.some((i) => i.id === prev)) return prev;
        return iocData.items[0]?.id ?? prev;
      });
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Unable to load risk summary.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser]);

  const loadIocRisk = useCallback(
    async (iocId: string) => {
      if (!currentUser || !iocId) {
        setDetail(null);
        return;
      }
      const { apiBaseUrl } = getFrontendEnv();
      try {
        const resp = await globalThis.fetch(`${apiBaseUrl}/risk-assessment/iocs/${iocId}`, {
          credentials: "include",
        });
        const body = await resp.json().catch(() => null);
        if (!resp.ok) {
          throw new Error(extractApiError(body, resp.status));
        }
        if (!isMountedRef.current) return;
        setDetail(body as IOCRiskDetail);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setErrorMessage(err instanceof Error ? err.message : "Unable to load IOC risk details.");
      }
    },
    [currentUser]
  );

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (selectedIocId) {
      void loadIocRisk(selectedIocId);
    }
  }, [selectedIocId, loadIocRisk]);

  const handleEvaluate = async () => {
    if (!selectedIocId) {
      setErrorMessage("Select an organization IOC first.");
      return;
    }
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to evaluate risk.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/risk-assessment/iocs/${selectedIocId}/evaluate`,
        {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          credentials: "include",
          body: JSON.stringify({}),
        }
      );
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const evaluated = body as RiskAssessment;
      if (!isMountedRef.current) return;
      setNotice(
        `Evaluated risk band '${evaluated.risk_band}' ` +
          `(${evaluated.risk_score === null ? "Unknown score" : `${evaluated.risk_score}/100`}, ` +
          `confidence ${evaluated.confidence}%).`
      );
      await Promise.all([loadIocRisk(selectedIocId), loadBootstrap()]);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Risk evaluation failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleRecordReputation = async (event: FormEvent) => {
    event.preventDefault();
    if (!selectedIocId) {
      setErrorMessage("Select an organization IOC first.");
      return;
    }
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to record reputation.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(
        `${apiBaseUrl}/risk-assessment/iocs/${selectedIocId}/reputation`,
        {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          credentials: "include",
          body: JSON.stringify({
            provider: repProvider,
            verdict: repVerdict,
            provider_score: repScore.trim() ? Number(repScore) : null,
            confidence: Number(repConfidence),
            source_reference_url: repRefUrl.trim() || null,
            evidence_summary: repSummary.trim() || null,
            limitations: repLimitations.trim() || null,
          }),
        }
      );
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setRepScore("");
      setRepRefUrl("");
      setRepSummary("");
      setRepLimitations("");
      setNotice("Provider reputation verdict recorded.");
      await loadIocRisk(selectedIocId);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to record reputation.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const latest = detail?.latest_assessment ?? null;
  const selectedIoc = iocs.find((i) => i.id === selectedIocId) ?? null;

  return (
    <section className="status-card" aria-labelledby="risk-heading">
      <div className="status-header">
        <div>
          <h2 id="risk-heading" className="panel-title">
            Reputation &amp; Risk Assessment (M23)
          </h2>
          <p className="panel-subtitle">
            Deterministic, explainable offline risk synthesis combining M19/M21 signals,
            internal intel &amp; CERT-In cross-references, M22 enrichment, and recorded verdicts.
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

      {!currentUser && (
        <p className="muted-line">Sign in to evaluate IOC reputation and explainable risk.</p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Risk Assessment Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          {summary && (
            <div className="meta-grid" aria-label="Organization risk distribution">
              <div className="meta-item">
                <dt>Critical</dt>
                <dd>{summary.by_risk_band.critical ?? 0}</dd>
              </div>
              <div className="meta-item">
                <dt>High</dt>
                <dd>{summary.by_risk_band.high ?? 0}</dd>
              </div>
              <div className="meta-item">
                <dt>Medium</dt>
                <dd>{summary.by_risk_band.medium ?? 0}</dd>
              </div>
              <div className="meta-item">
                <dt>Low</dt>
                <dd>{summary.by_risk_band.low ?? 0}</dd>
              </div>
              <div className="meta-item">
                <dt>Unknown / Insufficient Evidence</dt>
                <dd>{summary.by_risk_band.unknown ?? 0}</dd>
              </div>
              <div className="meta-item">
                <dt>Unassessed</dt>
                <dd>{summary.unassessed_iocs}</dd>
              </div>
            </div>
          )}

          <div className="sub-card auth-form">
            <h3 className="sub-card-title">Select Organization IOC</h3>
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
                Target: <span className="tiny-pill">{selectedIoc.ioc_type}</span>{" "}
                <code className="mono-strong">{selectedIoc.defanged_value}</code>
              </div>
            )}
            {canManage && (
              <div className="action-row">
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => void handleEvaluate()}
                  disabled={busy || !selectedIocId}
                >
                  {busy ? "Evaluating..." : "Evaluate Explainable Risk"}
                </button>
              </div>
            )}
          </div>

          <div className="error-box" role="status" aria-label="Data Limitations & Missing Evidence">
            <strong>Data Limitations &amp; Missing Evidence:</strong> Unavailable or missing data
            is unknown and never proves an indicator is benign.
          </div>

          {detail && (
            <div className="sub-card">
              <h3 className="sub-card-title">
                Explainable Risk Assessment for{" "}
                <code className="mono-strong">{detail.defanged_value}</code>
              </h3>
              {!latest ? (
                <p className="muted-line">No risk assessment recorded yet for this IOC.</p>
              ) : (
                <>
                  <div className="revision-top">
                    <span className="tiny-pill">{latest.risk_band}</span>
                    <span className="mono-strong">
                      {latest.risk_score === null
                        ? "Unknown — Insufficient Evidence"
                        : `${latest.risk_score} / 100`}
                    </span>
                    <span className="tiny-pill tiny-pill-muted">
                      confidence: {latest.confidence}% (not certainty)
                    </span>
                    <span className="tiny-pill tiny-pill-muted">{latest.data_completeness}</span>
                    <span className="epistemic-badge epistemic-claim">
                      {latest.epistemic_label}
                    </span>
                    <span className="tiny-pill tiny-pill-muted">
                      gaps: {latest.missing_evidence_count}
                    </span>
                  </div>
                  <p className="revision-desc">{latest.explanation_summary}</p>

                  <h4>Evidence Signals</h4>
                  {latest.signals.length === 0 ? (
                    <p className="muted-line">No directional or context evidence signals found.</p>
                  ) : (
                    <ul className="revision-list" aria-label="Evidence Signals table">
                      {latest.signals.map((sig) => (
                        <li key={`${sig.code}-${sig.source}`} className="revision-item">
                          <div className="revision-top">
                            <span className="tiny-pill">{sig.label}</span>
                            <span className="tiny-pill tiny-pill-muted">{sig.direction}</span>
                            <span className="tiny-pill tiny-pill-muted">
                              weight: {sig.weight >= 0 ? `+${sig.weight}` : sig.weight}
                            </span>
                            <span className="tiny-pill tiny-pill-muted">{sig.source}</span>
                            <span className="epistemic-badge epistemic-claim">
                              {sig.epistemic_label}
                            </span>
                          </div>
                          <div className="revision-meta">{sig.evidence}</div>
                        </li>
                      ))}
                    </ul>
                  )}

                  {latest.limitations.length > 0 && (
                    <>
                      <h4>Assessment Limitations</h4>
                      <ul className="revision-list">
                        {latest.limitations.map((lim, idx) => (
                          <li key={`${idx}-${lim.slice(0, 16)}`} className="revision-item">
                            <span className="revision-meta">{lim}</span>
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </>
              )}
            </div>
          )}

          {canManage && selectedIocId && (
            <form
              className="sub-card auth-form"
              onSubmit={(e) => void handleRecordReputation(e)}
            >
              <h3 className="sub-card-title">Record Provider Reputation</h3>
              <div className="filter-row">
                <label className="form-field">
                  <span>Provider</span>
                  <select
                    className="filter-input"
                    value={repProvider}
                    onChange={(e) => setRepProvider(e.target.value as ReputationProvider)}
                  >
                    <option value="manual_provider_report">manual_provider_report</option>
                    <option value="public_blocklist_note">public_blocklist_note</option>
                    <option value="internal_intel_sightings">internal_intel_sightings</option>
                    <option value="certin_crossref">certin_crossref</option>
                    <option value="enrichment_signals">enrichment_signals</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Verdict</span>
                  <select
                    className="filter-input"
                    value={repVerdict}
                    onChange={(e) => setRepVerdict(e.target.value as ReputationVerdict)}
                  >
                    <option value="malicious">malicious</option>
                    <option value="suspicious">suspicious</option>
                    <option value="benign">benign</option>
                    <option value="unknown">unknown</option>
                    <option value="unavailable">unavailable</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Score (0–100, optional)</span>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    className="filter-input"
                    value={repScore}
                    onChange={(e) => setRepScore(e.target.value)}
                  />
                </label>
                <label className="form-field">
                  <span>Confidence (0–100)</span>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    className="filter-input"
                    value={repConfidence}
                    onChange={(e) => setRepConfidence(e.target.value)}
                    required
                  />
                </label>
              </div>
              <div className="filter-row">
                <label className="form-field">
                  <span>Source Reference URL (optional)</span>
                  <input
                    type="url"
                    className="filter-input"
                    value={repRefUrl}
                    onChange={(e) => setRepRefUrl(e.target.value)}
                    placeholder="https://advisory.example.org/report"
                  />
                </label>
                <label className="form-field">
                  <span>Evidence Summary</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={repSummary}
                    onChange={(e) => setRepSummary(e.target.value)}
                    placeholder="Observed in verified blocklist note..."
                  />
                </label>
              </div>
              <label className="form-field">
                <span>Limitations (optional)</span>
                <input
                  type="text"
                  className="filter-input"
                  value={repLimitations}
                  onChange={(e) => setRepLimitations(e.target.value)}
                />
              </label>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={busy}>
                  Save Reputation Result
                </button>
              </div>
            </form>
          )}

          {detail && (
            <div className="sub-card">
              <h3 className="sub-card-title">Provider Reputation History</h3>
              {detail.reputation_results.length === 0 ? (
                <p className="muted-line">No provider reputation results recorded yet.</p>
              ) : (
                <ul className="revision-list">
                  {detail.reputation_results.map((rep) => {
                    const safeRef = safeExternalUrl(rep.source_reference_url);
                    return (
                      <li key={rep.id} className="revision-item">
                        <div className="revision-top">
                          <span className="tiny-pill">{rep.provider}</span>
                          <span className="tiny-pill tiny-pill-muted">{rep.verdict}</span>
                          <span className="tiny-pill tiny-pill-muted">
                            score: {rep.provider_score === null ? "—" : rep.provider_score}
                          </span>
                          <span className="tiny-pill tiny-pill-muted">
                            confidence: {rep.confidence}%
                          </span>
                          <span className="tiny-pill tiny-pill-muted">
                            {rep.is_stale ? "Stale" : "Fresh"}
                          </span>
                          <span className="revision-meta">{rep.checked_at}</span>
                        </div>
                        {rep.evidence_summary && (
                          <div className="revision-meta">{rep.evidence_summary}</div>
                        )}
                        {rep.limitations && (
                          <div className="revision-meta">
                            <strong>Limitations:</strong> {rep.limitations}
                          </div>
                        )}
                        {safeRef && (
                          <div className="revision-meta">
                            <a href={safeRef} target="_blank" rel="noopener noreferrer">
                              Source Reference
                            </a>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
