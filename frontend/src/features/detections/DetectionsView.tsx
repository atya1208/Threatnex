import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { EmptyState, ErrorBanner, LoadingSkeleton } from "../../components/ui/StateViews";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

interface ValidationDiagnostic {
  severity: "error" | "warning";
  code: string;
  message: string;
  suggestion: string;
  line: number | null;
  column: number | null;
}

interface DetectionValidationResult {
  rule_format: string;
  status: "valid" | "valid_with_warnings" | "invalid";
  parser_mode: string;
  limitation_note: string;
  diagnostics: ValidationDiagnostic[];
}

interface DetectionRuleItem {
  id: string;
  rule_code: string;
  title: string;
  rule_format: "yara" | "sigma" | "snort" | "kql_hunt" | "suricata";
  rule_content: string;
  severity: string;
  status: string;
  epistemic_label: "analyst_draft" | "tested_detection";
  tlp: string;
  mitre_technique_ids: string[];
  linked_entity_type: string;
  linked_entity_id: string | null;
  author_notes: string | null;
  validation_status?: "valid" | "valid_with_warnings" | "invalid";
  validation_warnings: string[];
  validation_diagnostics?: ValidationDiagnostic[];
  created_at: string;
  updated_at: string;
}

const VALIDATION_LABEL: Record<"valid" | "valid_with_warnings" | "invalid", string> = {
  valid: "Valid",
  valid_with_warnings: "Valid with warnings",
  invalid: "Invalid",
};

const EXPORT_EXT_OPTIONS: Record<string, string[]> = {
  yara: ["yar", "yara"],
  sigma: ["yml", "yaml"],
  snort: ["rules"],
  suricata: ["rules"],
  kql_hunt: ["kql"],
};

interface DetectionsViewProps {
  currentUser: AuthUser;
  csrfToken: string | null;
}

const FORMATS = ["yara", "sigma", "snort", "suricata", "kql_hunt"] as const;
const LINKED_TYPES = [
  "none",
  "malware",
  "campaign",
  "hunt_case",
  "report",
  "threat_actor",
  "vulnerability",
] as const;

export function DetectionsView({ currentUser, csrfToken }: DetectionsViewProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";
  const isAdmin = currentUser.role === "admin";

  const [rules, setRules] = useState<DetectionRuleItem[]>([]);
  const [selected, setSelected] = useState<DetectionRuleItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [fmtFilter, setFmtFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [searchQ, setSearchQ] = useState("");

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [ruleCode, setRuleCode] = useState("");
  const [title, setTitle] = useState("");
  const [ruleFormat, setRuleFormat] = useState<string>("yara");
  const [severity, setSeverity] = useState<string>("medium");
  const [tlp, setTlp] = useState<string>("tlp_amber");
  const [mitreInput, setMitreInput] = useState("");
  const [linkedType, setLinkedType] = useState<string>("none");
  const [linkedId, setLinkedId] = useState("");
  const [ruleContent, setRuleContent] = useState("");
  const [validating, setValidating] = useState(false);
  const [draftValidation, setDraftValidation] = useState<DetectionValidationResult | null>(null);

  const loadRules = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (fmtFilter) qs.set("rule_format", fmtFilter);
      if (statusFilter) qs.set("status", statusFilter);
      if (searchQ.trim()) qs.set("q", searchQ.trim());
      const res = await fetch(`${apiBase}/api/v1/detections?${qs.toString()}`, {
        credentials: "include",
      });
      if (!res.ok) throw new Error(`Failed to load detection rules (HTTP ${res.status}).`);
      const list = (await res.json()) as DetectionRuleItem[];
      setRules(list);
      if (list.length > 0 && !selected) setSelected(list[0]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load detection rules.");
    } finally {
      setLoading(false);
    }
  }, [apiBase, fmtFilter, statusFilter, searchQ, selected]);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const mitreIds = mitreInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch(`${apiBase}/api/v1/detections`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          rule_code: ruleCode.trim(),
          title: title.trim(),
          rule_format: ruleFormat,
          rule_content: ruleContent,
          severity,
          tlp,
          mitre_technique_ids: mitreIds,
          linked_entity_type: linkedType,
          linked_entity_id: linkedType !== "none" && linkedId.trim() ? linkedId.trim() : null,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Create rule failed (HTTP ${res.status}).`);
      }
      const created = (await res.json()) as DetectionRuleItem;
      setSelected(created);
      setShowCreate(false);
      setRuleCode("");
      setTitle("");
      setMitreInput("");
      setRuleContent("");
      setLinkedId("");
      setDraftValidation(null);
      setNotice(`Created detection rule ${created.rule_code}.`);
      await loadRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create detection rule.");
    } finally {
      setBusy(false);
    }
  };

  const handleValidateDraft = async () => {
    setValidating(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/detections/validate`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          rule_format: ruleFormat,
          rule_content: ruleContent,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Validation request failed (HTTP ${res.status}).`);
      }
      const report = (await res.json()) as DetectionValidationResult;
      setDraftValidation(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Validation failed.");
    } finally {
      setValidating(false);
    }
  };

  const handleStatusChange = async (id: string, nextStatus: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/detections/${id}`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          status: nextStatus,
          ...(nextStatus === "active" ? { epistemic_label: "tested_detection" } : {}),
        }),
      });
      if (!res.ok) throw new Error(`Update failed (HTTP ${res.status}).`);
      const updated = (await res.json()) as DetectionRuleItem;
      setSelected(updated);
      setNotice(`Rule ${updated.rule_code} marked ${updated.status}.`);
      await loadRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Update failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/detections/${id}`, {
        method: "DELETE",
        credentials: "include",
        headers: { ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
      });
      if (!res.ok) throw new Error(`Delete failed (HTTP ${res.status}).`);
      setSelected(null);
      setNotice("Detection rule deleted.");
      await loadRules();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async (content: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setNotice("Rule copied to clipboard.");
    } catch {
      setError("Clipboard copy unavailable in this browser context.");
    }
  };

  return (
    <section className="panel" aria-label="Detection Engineering Workbench">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Detection Engineering Workbench (M46)</h2>
          <p className="panel-subtitle">
            Org-private YARA, Sigma, Snort, Suricata, and KQL rule library with plain-text sanity
            checks and safe export.
          </p>
        </div>
        {canMutate && (
          <button
            type="button"
            className="action-btn"
            onClick={() => setShowCreate((prev) => !prev)}
          >
            {showCreate ? "Close Form" : "New Detection Rule"}
          </button>
        )}
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadRules()} />}
      {notice && (
        <div className="status-card" role="status">
          {notice}
        </div>
      )}

      {showCreate && canMutate && (
        <form className="sub-card" onSubmit={(e) => void handleCreate(e)}>
          <h3 className="sub-card-title">Create Detection Rule</h3>
          <div className="meta-grid">
            <label>
              Rule Code
              <input
                type="text"
                required
                value={ruleCode}
                onChange={(e) => setRuleCode(e.target.value)}
                placeholder="TNX-YARA-001"
              />
            </label>
            <label>
              Title
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Cobalt Strike Beacon Check"
              />
            </label>
            <label>
              Format
              <select value={ruleFormat} onChange={(e) => setRuleFormat(e.target.value)}>
                {FORMATS.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Severity
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="info">info</option>
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </label>
            <label>
              TLP
              <select value={tlp} onChange={(e) => setTlp(e.target.value)}>
                <option value="tlp_clear">tlp_clear</option>
                <option value="tlp_green">tlp_green</option>
                <option value="tlp_amber">tlp_amber</option>
                <option value="tlp_amber_strict">tlp_amber_strict</option>
                <option value="tlp_red">tlp_red</option>
              </select>
            </label>
            <label>
              MITRE ATT&amp;CK IDs (comma-separated)
              <input
                type="text"
                value={mitreInput}
                onChange={(e) => setMitreInput(e.target.value)}
                placeholder="T1059, T1071.001"
              />
            </label>
            <label>
              Linked Entity Type
              <select value={linkedType} onChange={(e) => setLinkedType(e.target.value)}>
                {LINKED_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            {linkedType !== "none" && (
              <label>
                Linked Entity UUID
                <input
                  type="text"
                  value={linkedId}
                  onChange={(e) => setLinkedId(e.target.value)}
                  placeholder="UUID"
                />
              </label>
            )}
          </div>
          <label>
            Rule Content (plain text)
            <textarea
              rows={6}
              required
              value={ruleContent}
              onChange={(e) => setRuleContent(e.target.value)}
              placeholder="rule example { condition: true }"
              style={{ fontFamily: "monospace" }}
            />
          </label>
          <div className="action-row">
            <button
              type="button"
              className="action-btn action-btn-secondary"
              disabled={validating || busy || !ruleContent.trim()}
              onClick={() => void handleValidateDraft()}
            >
              {validating ? "Validating..." : "Validate Draft"}
            </button>
            <button type="submit" className="action-btn" disabled={busy}>
              Save Rule
            </button>
          </div>
          {draftValidation && (
            <div className="sub-card" role="status" aria-label="Draft validation diagnostics">
              <div className="sub-card-header">
                <strong>Validation Status: {VALIDATION_LABEL[draftValidation.status]}</strong>
                <span className="tiny-pill tiny-pill-muted">{draftValidation.parser_mode}</span>
              </div>
              <p className="revision-meta">{draftValidation.limitation_note}</p>
              {draftValidation.diagnostics.length === 0 ? (
                <p className="revision-meta">No structural issues detected.</p>
              ) : (
                <ul className="revision-list">
                  {draftValidation.diagnostics.map((d, idx) => (
                    <li key={`${d.code}-${idx}`} className="revision-meta">
                      <strong>[{d.severity.toUpperCase()}]</strong>
                      {d.line !== null ? ` L${d.line}${d.column !== null ? `:C${d.column}` : ""}` : ""}{" "}
                      {d.message} — <em>{d.suggestion}</em>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      )}

      <div className="meta-grid" aria-label="Detection rule filters">
        <label>
          Format
          <select value={fmtFilter} onChange={(e) => setFmtFilter(e.target.value)}>
            <option value="">All formats</option>
            {FORMATS.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
        </label>
        <label>
          Status
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="draft">draft</option>
            <option value="reviewed">reviewed</option>
            <option value="active">active</option>
            <option value="deprecated">deprecated</option>
          </select>
        </label>
        <label>
          Search
          <input
            type="search"
            value={searchQ}
            onChange={(e) => setSearchQ(e.target.value)}
            placeholder="Code or title..."
          />
        </label>
      </div>

      {loading ? (
        <LoadingSkeleton label="Loading detection rules..." />
      ) : rules.length === 0 ? (
        <EmptyState
          title="No detection rules yet"
          description="Create a YARA, Sigma, Snort, Suricata, or KQL rule to start your library."
        />
      ) : (
        <div className="summary-split">
          <div className="sub-card">
            <h3 className="sub-card-title">Rule Library ({rules.length})</h3>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Title</th>
                  <th>Format</th>
                  <th>Severity</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr
                    key={r.id}
                    onClick={() => setSelected(r)}
                    style={{ cursor: "pointer" }}
                  >
                    <td>{r.rule_code}</td>
                    <td>{r.title}</td>
                    <td>
                      <span className="tiny-pill">{r.rule_format}</span>
                    </td>
                    <td>{r.severity}</td>
                    <td>{r.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selected && (
            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">
                  {selected.rule_code} — {selected.title}
                </h3>
                <div className="action-row">
                  <span className="tiny-pill">
                    {selected.epistemic_label === "tested_detection"
                      ? "Tested Detection"
                      : "Analyst Draft"}
                  </span>
                  <span className="tiny-pill tiny-pill-muted">{selected.tlp}</span>
                </div>
              </div>
              {selected.linked_entity_type !== "none" && (
                <p className="revision-meta">Linked Entity: {selected.linked_entity_type}</p>
              )}
              {selected.mitre_technique_ids.length > 0 && (
                <p className="revision-meta">
                  ATT&amp;CK: {selected.mitre_technique_ids.join(", ")}
                </p>
              )}
              {selected.validation_status && (
                <p className="revision-meta">
                  Validation:{" "}
                  <span className="tiny-pill">
                    {VALIDATION_LABEL[selected.validation_status]}
                  </span>
                </p>
              )}
              {selected.validation_diagnostics && selected.validation_diagnostics.length > 0 ? (
                <ul className="revision-list" aria-label="Rule validation diagnostics">
                  {selected.validation_diagnostics.map((d, idx) => (
                    <li key={`${d.code}-${idx}`} className="revision-meta">
                      <strong>[{d.severity.toUpperCase()}]</strong>
                      {d.line !== null ? ` L${d.line}${d.column !== null ? `:C${d.column}` : ""}` : ""}{" "}
                      {d.message} — <em>{d.suggestion}</em>
                    </li>
                  ))}
                </ul>
              ) : (
                selected.validation_warnings.length > 0 && (
                  <ul className="revision-list">
                    {selected.validation_warnings.map((w, idx) => (
                      <li key={idx} className="revision-meta">
                        Warning: {w}
                      </li>
                    ))}
                  </ul>
                )
              )}
              <pre
                style={{
                  fontFamily: "monospace",
                  whiteSpace: "pre-wrap",
                  padding: "0.75rem",
                  borderRadius: "6px",
                  background: "var(--surface-elevated, #0f172a)",
                  overflowX: "auto",
                }}
              >
                {selected.rule_content}
              </pre>
              <div className="action-row">
                <button
                  type="button"
                  className="action-btn action-btn-secondary action-btn-compact"
                  onClick={() => void handleCopy(selected.rule_content)}
                >
                  Copy Rule
                </button>
                {(EXPORT_EXT_OPTIONS[selected.rule_format] ?? ["txt"]).map((ext) => (
                  <a
                    key={ext}
                    href={`${apiBase}/api/v1/detections/${selected.id}/export?ext=${ext}`}
                    className="action-btn action-btn-secondary action-btn-compact"
                  >
                    Export .{ext}
                  </a>
                ))}
                {canMutate && (
                  <>
                    <button
                      type="button"
                      className="action-btn action-btn-compact"
                      disabled={busy}
                      onClick={() => void handleStatusChange(selected.id, "reviewed")}
                    >
                      Mark Reviewed
                    </button>
                    <button
                      type="button"
                      className="action-btn action-btn-compact"
                      disabled={busy}
                      onClick={() => void handleStatusChange(selected.id, "active")}
                    >
                      Activate
                    </button>
                  </>
                )}
                {isAdmin && (
                  <button
                    type="button"
                    className="action-btn action-btn-secondary action-btn-compact"
                    disabled={busy}
                    onClick={() => void handleDelete(selected.id)}
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
