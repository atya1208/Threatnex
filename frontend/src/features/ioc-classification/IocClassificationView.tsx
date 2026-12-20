import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type OptionalIOCType =
  | ""
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "md5"
  | "sha1"
  | "sha256"
  | "email";

interface WarningItem {
  code: string;
  message: string;
}

interface ClassificationEntry {
  raw_value: string;
  validation_status: "valid" | "warning" | "invalid";
  detected_ioc_type: string | null;
  normalized_value: string | null;
  defanged_value: string | null;
  ioc_subtype: string | null;
  network_scope: string;
  is_routable: boolean | null;
  warnings: WarningItem[];
  metadata: Record<string, unknown>;
  error_message: string | null;
}

interface InspectSummary {
  total: number;
  valid: number;
  warning: number;
  invalid: number;
  by_type: Record<string, number>;
  by_subtype: Record<string, number>;
}

interface OrgClassificationSummary {
  total_iocs: number;
  by_validation_status: Record<string, number>;
  by_network_scope: Record<string, number>;
  by_subtype: Record<string, number>;
  top_warnings: Record<string, number>;
}

interface IocClassificationViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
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
  return `IOC classification request failed (HTTP ${status}).`;
}

export function IocClassificationView({ currentUser, csrfToken }: IocClassificationViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [orgSummary, setOrgSummary] = useState<OrgClassificationSummary>({
    total_iocs: 0,
    by_validation_status: {},
    by_network_scope: {},
    by_subtype: {},
    top_warnings: {},
  });

  const [rawInput, setRawInput] = useState("");
  const [explicitType, setExplicitType] = useState<OptionalIOCType>("");
  const [inspectSummary, setInspectSummary] = useState<InspectSummary | null>(null);
  const [inspectResults, setInspectResults] = useState<ClassificationEntry[]>([]);
  const [classifierVersion, setClassifierVersion] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadSummary = useCallback(async () => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-classification/summary`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
      });
      if (!resp.ok) return;
      const data = (await resp.json()) as OrgClassificationSummary;
      if (!isMountedRef.current) return;
      setOrgSummary(data);
    } catch {
      // Non-fatal on initial load
    }
  }, [currentUser]);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  const handleInspect = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to run validation.");
      return;
    }
    const lines = rawInput
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) {
      setErrorMessage("Paste at least one indicator (max 100).");
      return;
    }
    if (lines.length > 100) {
      setErrorMessage(`Too many indicators (${lines.length}). Maximum allowed is 100.`);
      return;
    }

    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-classification/inspect`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          entries: lines.map((value) => ({
            value,
            ioc_type: explicitType || null,
          })),
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as {
        classifier_version: string;
        summary: InspectSummary;
        results: ClassificationEntry[];
      };
      if (!isMountedRef.current) return;
      setClassifierVersion(data.classifier_version);
      setInspectSummary(data.summary);
      setInspectResults(data.results);
      setNotice(
        `Inspected ${data.summary.total} indicator(s): ${data.summary.valid} valid, ${data.summary.warning} warning, ${data.summary.invalid} invalid. Zero DB writes.`
      );
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Validation failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleReclassify = async () => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to reclassify IOCs.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/ioc-classification/reclassify`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ reclassify_all: true }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const stats = body as {
        scanned: number;
        updated: number;
        valid_count: number;
        warning_count: number;
      };
      if (!isMountedRef.current) return;
      setNotice(
        `Reclassified ${stats.updated}/${stats.scanned} stored IOCs (${stats.valid_count} valid, ${stats.warning_count} warnings).`
      );
      await loadSummary();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Reclassification failed.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const validStored = orgSummary.by_validation_status.valid ?? 0;
  const warningStored = orgSummary.by_validation_status.warning ?? 0;
  const nonRoutableStored =
    (orgSummary.by_network_scope.private ?? 0) +
    (orgSummary.by_network_scope.loopback ?? 0) +
    (orgSummary.by_network_scope.link_local ?? 0) +
    (orgSummary.by_network_scope.reserved ?? 0);

  return (
    <section className="status-card" aria-labelledby="ioc-classification-heading">
      <div className="status-header">
        <div>
          <h2 id="ioc-classification-heading" className="panel-title">
            IOC Validation &amp; Classification (M21)
          </h2>
          <p className="panel-subtitle">
            100% deterministic offline validation, subtype/scope classification, and technical
            heuristic warnings. Zero live DNS/RDAP/WHOIS lookups (deferred to M22).
          </p>
        </div>
        {currentUser && (
          <div className="action-row">
            {canManage && (
              <button
                type="button"
                className="action-btn"
                onClick={() => void handleReclassify()}
                disabled={busy}
              >
                Reclassify Stored IOCs
              </button>
            )}
            <button
              type="button"
              className="action-btn action-btn-secondary"
              onClick={() => void loadSummary()}
            >
              Refresh Summary
            </button>
          </div>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to inspect IOC validation and classification metrics.</p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Classification Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Organization classification summary">
            <div className="meta-item">
              <dt>Valid</dt>
              <dd>{validStored}</dd>
            </div>
            <div className="meta-item">
              <dt>Warnings</dt>
              <dd>{warningStored}</dd>
            </div>
            <div className="meta-item">
              <dt>Non-Routable / Internal</dt>
              <dd>{nonRoutableStored}</dd>
            </div>
            <div className="meta-item">
              <dt>Total Stored IOCs</dt>
              <dd>{orgSummary.total_iocs}</dd>
            </div>
          </div>

          <div className="flag-row" aria-label="Top warning codes">
            {Object.entries(orgSummary.by_subtype).map(([st, cnt]) => (
              <span key={`st-${st}`} className="tiny-pill tiny-pill-muted">
                {st}: {cnt}
              </span>
            ))}
            {Object.entries(orgSummary.top_warnings).map(([code, cnt]) => (
              <span key={`w-${code}`} className="tiny-pill">
                {code}: {cnt}
              </span>
            ))}
          </div>

          <form className="sub-card auth-form" onSubmit={(e) => void handleInspect(e)}>
            <h3 className="sub-card-title">
              Interactive Multi-Indicator Validator &amp; Classifier (1–100 items, offline)
            </h3>
            <label className="form-field">
              <span>Expected Type (optional)</span>
              <select
                className="filter-input compact-select"
                value={explicitType}
                onChange={(e) => setExplicitType(e.target.value as OptionalIOCType)}
              >
                <option value="">Auto-detect</option>
                <option value="ipv4">ipv4</option>
                <option value="ipv6">ipv6</option>
                <option value="domain">domain</option>
                <option value="url">url</option>
                <option value="md5">md5</option>
                <option value="sha1">sha1</option>
                <option value="sha256">sha256</option>
                <option value="email">email</option>
              </select>
            </label>
            <label className="form-field">
              <span>Indicators (one per line, raw or defanged, max 100)</span>
              <textarea
                className="filter-input"
                rows={5}
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                placeholder={
                  "10.0.0.1\n198[.]51[.]100[.]12\nhxxp://192.168.1.5:8080/login\nxn--p1ai.duckdns.org\nuser@gmail.com"
                }
                required
              />
            </label>
            <div className="action-row">
              <button type="submit" className="action-btn" disabled={busy}>
                Validate &amp; Classify
              </button>
            </div>
          </form>

          {inspectSummary && (
            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">
                  Inspection Results ({classifierVersion ?? "m21.1"})
                </h3>
                <div className="flag-row">
                  <span className="tiny-pill tiny-pill-muted">
                    Valid: {inspectSummary.valid}
                  </span>
                  <span className="tiny-pill">Warning: {inspectSummary.warning}</span>
                  <span className="tiny-pill tiny-pill-muted">
                    Invalid: {inspectSummary.invalid}
                  </span>
                </div>
              </div>

              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>Defanged / Raw Value</th>
                      <th>Type / Subtype</th>
                      <th>Network Scope</th>
                      <th>Warnings / Error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {inspectResults.map((row, idx) => (
                      <tr key={`${row.raw_value}-${idx}`}>
                        <td>
                          <span className="tiny-pill">{row.validation_status}</span>
                        </td>
                        <td>
                          <code>{row.defanged_value ?? row.raw_value}</code>
                        </td>
                        <td>
                          {row.detected_ioc_type ?? "—"} / {row.ioc_subtype ?? "—"}
                        </td>
                        <td>
                          {row.network_scope}
                          {row.is_routable === false
                            ? " (non-routable)"
                            : row.is_routable === true
                              ? " (routable)"
                              : ""}
                        </td>
                        <td>
                          {row.error_message ? (
                            row.error_message
                          ) : row.warnings.length === 0 ? (
                            "—"
                          ) : (
                            <div className="flag-row">
                              {row.warnings.map((w) => (
                                <span key={w.code} className="tiny-pill tiny-pill-muted">
                                  {w.code}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
