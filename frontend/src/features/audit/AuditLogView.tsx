import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { AuthUser } from "../auth/types";
import { formatAnalystTimestamp } from "../../lib/timeFormat";
import { AuditApiError, fetchAuditLogs } from "./auditApi";
import type { AuditLogFilters, AuditLogPage } from "./types";

interface AuditLogViewProps {
  currentUser: AuthUser | null;
}

const PAGE_SIZE = 25;

export function AuditLogView({ currentUser }: AuditLogViewProps) {
  const isMountedRef = useRef(true);
  const [action, setAction] = useState("");
  const [actorId, setActorId] = useState("");
  const [targetType, setTargetType] = useState("");
  const [targetId, setTargetId] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [appliedFilters, setAppliedFilters] = useState<AuditLogFilters>({
    limit: PAGE_SIZE,
    offset: 0,
  });

  const [page, setPage] = useState<AuditLogPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const isAdmin = currentUser?.role === "admin";

  const loadLogs = useCallback(
    async (filters: AuditLogFilters) => {
      if (!currentUser || !isAdmin) {
        setPage(null);
        return;
      }
      setLoading(true);
      setErrorMessage(null);
      try {
        const result = await fetchAuditLogs(filters);
        if (!isMountedRef.current) return;
        setPage(result);
      } catch (err: unknown) {
        if (!isMountedRef.current) return;
        setPage(null);
        setErrorMessage(err instanceof AuditApiError ? err.message : "Failed to load audit logs.");
      } finally {
        if (isMountedRef.current) setLoading(false);
      }
    },
    [currentUser, isAdmin]
  );

  useEffect(() => {
    void loadLogs(appliedFilters);
  }, [appliedFilters, loadLogs]);

  const handleApply = (event: FormEvent) => {
    event.preventDefault();
    setAppliedFilters({
      action,
      actor_user_id: actorId,
      target_type: targetType,
      target_id: targetId,
      date_from: dateFrom ? new Date(dateFrom).toISOString() : undefined,
      date_to: dateTo ? new Date(dateTo).toISOString() : undefined,
      limit: PAGE_SIZE,
      offset: 0,
    });
  };

  const handleReset = () => {
    setAction("");
    setActorId("");
    setTargetType("");
    setTargetId("");
    setDateFrom("");
    setDateTo("");
    setAppliedFilters({ limit: PAGE_SIZE, offset: 0 });
  };

  const currentOffset = appliedFilters.offset ?? 0;

  return (
    <section
      className="status-card"
      aria-labelledby="audit-heading"
      style={{ maxWidth: "1400px", margin: "0 auto", width: "100%" }}
    >
      <div className="status-header">
        <div>
          <h2 id="audit-heading" className="panel-title">
            Activity Audit Log
          </h2>
          <p className="panel-subtitle">
            Read-only, organization-scoped security events with secret-redacted metadata and
            append-only PostgreSQL RLS protection.
          </p>
        </div>

        {currentUser && isAdmin && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadLogs(appliedFilters)}
            disabled={loading}
          >
            {loading ? "Loading..." : "Refresh Logs"}
          </button>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in as an organization administrator to inspect audit logs.</p>
      )}

      {currentUser && !isAdmin && (
        <div className="warn-box" role="alert">
          <strong>Admin Access Required:</strong> Your role (<code>{currentUser.role}</code>) is not
          authorized to read organization audit logs.
        </div>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Audit Log Error:</strong> {errorMessage}
        </div>
      )}

      {currentUser && isAdmin && (
        <>
          <form className="auth-form" onSubmit={handleApply}>
            <div className="form-grid">
              <label className="form-field">
                <span>Action</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="user.role_changed"
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>Actor User ID</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="UUID"
                  value={actorId}
                  onChange={(e) => setActorId(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>Target Type</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="user"
                  value={targetType}
                  onChange={(e) => setTargetType(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>Target ID</span>
                <input
                  type="text"
                  className="filter-input"
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>From (UTC / Local)</span>
                <input
                  type="datetime-local"
                  className="filter-input"
                  value={dateFrom}
                  onChange={(e) => setDateFrom(e.target.value)}
                />
              </label>
              <label className="form-field">
                <span>To (UTC / Local)</span>
                <input
                  type="datetime-local"
                  className="filter-input"
                  value={dateTo}
                  onChange={(e) => setDateTo(e.target.value)}
                />
              </label>
            </div>
            <div className="action-row">
              <button type="submit" className="action-btn" disabled={loading}>
                Apply Filters
              </button>
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={handleReset}
                disabled={loading}
              >
                Reset
              </button>
            </div>
          </form>

          {page && (
            <>
              <div className="table-scroll">
                <table className="schema-table">
                  <thead>
                    <tr>
                      <th scope="col">Timestamp (UTC)</th>
                      <th scope="col">Action</th>
                      <th scope="col">Actor</th>
                      <th scope="col">Target</th>
                      <th scope="col">Details (Redacted)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.length === 0 ? (
                      <tr>
                        <td colSpan={5}>No audit events match the current filters.</td>
                      </tr>
                    ) : (
                      page.items.map((item) => (
                        <tr key={item.id}>
                          <td>
                            <span title={item.created_at}>
                              {formatAnalystTimestamp(item.created_at)}
                            </span>
                          </td>
                          <td>
                            <span className="tiny-pill">{item.action}</span>
                          </td>
                          <td>
                            <code>{item.actor_user_id ?? "system"}</code>
                          </td>
                          <td>
                            <code>
                              {item.target_type}
                              {item.target_id ? `:${item.target_id}` : ""}
                            </code>
                          </td>
                          <td>
                            <code>{JSON.stringify(item.details)}</code>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="status-header">
                <span className="muted-line">
                  Showing {page.items.length} of {page.total} events (offset {page.offset})
                </span>
                <div className="action-row">
                  <button
                    type="button"
                    className="action-btn action-btn-secondary"
                    disabled={loading || currentOffset === 0}
                    onClick={() =>
                      setAppliedFilters((prev) => ({
                        ...prev,
                        offset: Math.max(0, (prev.offset ?? 0) - PAGE_SIZE),
                      }))
                    }
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="action-btn action-btn-secondary"
                    disabled={loading || !page.has_more}
                    onClick={() =>
                      setAppliedFilters((prev) => ({
                        ...prev,
                        offset: (prev.offset ?? 0) + PAGE_SIZE,
                      }))
                    }
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
