import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClientError, fetchApiResponse } from "../../lib/apiClient";
import type { SystemSchemaResponse } from "./types";

type LoadState = "loading" | "ready" | "error";

export function SchemaInspectorPanel() {
  const isMountedRef = useRef(true);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [data, setData] = useState<SystemSchemaResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [selectedTable, setSelectedTable] = useState<string | null>(null);
  const [filterQuery, setFilterQuery] = useState("");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadSchema = useCallback(async () => {
    setLoadState("loading");
    setErrorMessage(null);
    try {
      const response = await fetchApiResponse<SystemSchemaResponse>("/system/schema");
      if (!isMountedRef.current) {
        return;
      }
      if (!response.ok || !response.data || !Array.isArray(response.data.tables)) {
        setData(null);
        setLoadState("error");
        setErrorMessage("Schema inspector endpoint returned an unexpected response.");
        return;
      }
      setData(response.data);
      setSelectedTable((prev) => {
        if (prev && response.data.tables.some((t) => t.name === prev)) {
          return prev;
        }
        return response.data.tables[0]?.name ?? null;
      });
      setLoadState("ready");
    } catch (err: unknown) {
      if (!isMountedRef.current) {
        return;
      }
      setData(null);
      setLoadState("error");
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage("Unable to load schema metadata from backend.");
      }
    }
  }, []);

  useEffect(() => {
    void loadSchema();
  }, [loadSchema]);

  const activeTable = useMemo(() => {
    if (!data || !data.tables.length) {
      return null;
    }
    return data.tables.find((t) => t.name === selectedTable) ?? data.tables[0];
  }, [data, selectedTable]);

  const normalizedFilter = filterQuery.trim().toLowerCase();

  const filteredColumns = useMemo(() => {
    if (!activeTable) return [];
    if (!normalizedFilter) return activeTable.columns;
    return activeTable.columns.filter((col) =>
      [col.name, col.type, col.server_default ?? "", col.foreign_keys.join(" ")]
        .join(" ")
        .toLowerCase()
        .includes(normalizedFilter)
    );
  }, [activeTable, normalizedFilter]);

  const filteredConstraints = useMemo(() => {
    if (!activeTable) return [];
    if (!normalizedFilter) return activeTable.constraints;
    return activeTable.constraints.filter((c) =>
      [c.name ?? "", c.type, c.definition].join(" ").toLowerCase().includes(normalizedFilter)
    );
  }, [activeTable, normalizedFilter]);

  const filteredIndexes = useMemo(() => {
    if (!activeTable) return [];
    if (!normalizedFilter) return activeTable.indexes;
    return activeTable.indexes.filter((idx) =>
      [idx.name ?? "", idx.columns.join(" "), idx.unique ? "unique" : ""]
        .join(" ")
        .toLowerCase()
        .includes(normalizedFilter)
    );
  }, [activeTable, normalizedFilter]);

  return (
    <section className="status-card" aria-labelledby="schema-inspector-heading">
      <div className="status-header">
        <div>
          <h2 id="schema-inspector-heading" className="panel-title">
            Schema &amp; Migration Inspector
          </h2>
          <p className="panel-subtitle">
            Read-only view of declared SQLAlchemy models, Alembic revision chain, and masked pool
            settings. Works offline without querying PostgreSQL.
          </p>
        </div>

        <button
          type="button"
          className="action-btn"
          onClick={() => void loadSchema()}
          disabled={loadState === "loading"}
          aria-label="Reload schema and migration metadata"
        >
          {loadState === "loading" ? "Loading..." : "Refresh Metadata"}
        </button>
      </div>

      {loadState === "error" && (
        <div className="warn-box" role="alert">
          <strong>Metadata Unavailable:</strong> {errorMessage ?? "Backend is unreachable."} Start
          the THREATNEX backend to inspect declared models and migrations.
        </div>
      )}

      {loadState === "loading" && !data && (
        <p className="muted-line">Loading declared schema and migration chain...</p>
      )}

      {data && (
        <>
          <div className="summary-split">
            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">Alembic Migration Chain</h3>
                <span className="status-badge status-warn">Live DB: Not Verified</span>
              </div>
              <dl className="compact-dl">
                <div>
                  <dt>Head Revision</dt>
                  <dd>{data.migrations.head_revision ?? "None"}</dd>
                </div>
                <div>
                  <dt>Total Revisions</dt>
                  <dd>{data.migrations.total_revisions}</dd>
                </div>
              </dl>
              {data.migrations.revisions.length > 0 && (
                <ul className="revision-list" aria-label="Migration revisions">
                  {data.migrations.revisions.map((rev) => (
                    <li key={rev.revision} className="revision-item">
                      <div className="revision-top">
                        <code className="mono-strong">{rev.revision}</code>
                        {rev.is_head && <span className="tiny-pill">HEAD</span>}
                      </div>
                      <span className="revision-desc">{rev.description}</span>
                      <span className="revision-meta">
                        Parent:{" "}
                        {Array.isArray(rev.down_revision)
                          ? rev.down_revision.join(", ")
                          : (rev.down_revision ?? "base (initial)")}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="sub-card">
              <div className="sub-card-header">
                <h3 className="sub-card-title">Connection Pool Config</h3>
                <span
                  className={`status-badge ${
                    data.database_config.configured ? "status-connected" : "status-warn"
                  }`}
                >
                  {data.database_config.configured ? "Configured" : "Unset"}
                </span>
              </div>
              <dl className="compact-dl">
                <div>
                  <dt>Dialect</dt>
                  <dd>{data.database_config.dialect ?? "—"}</dd>
                </div>
                <div>
                  <dt>Pool Size / Overflow</dt>
                  <dd>
                    {data.database_config.pool_size} / {data.database_config.max_overflow}
                  </dd>
                </div>
                <div>
                  <dt>Pool Timeout / Recycle</dt>
                  <dd>
                    {data.database_config.pool_timeout_seconds}s /{" "}
                    {data.database_config.pool_recycle_seconds}s
                  </dd>
                </div>
                <div>
                  <dt>Connect Timeout</dt>
                  <dd>{data.database_config.connect_timeout_seconds}s</dd>
                </div>
              </dl>
              <div className="masked-url-box">
                <span className="masked-label">Masked Target URL</span>
                <code className="masked-value">
                  {data.database_config.masked_url ?? "Not configured (credentials redacted)"}
                </code>
              </div>
            </div>
          </div>

          <div className="schema-explorer">
            <div className="explorer-toolbar">
              <div className="tab-list" role="tablist" aria-label="Declared database tables">
                {data.tables.map((table) => {
                  const isActive = activeTable?.name === table.name;
                  return (
                    <button
                      key={table.name}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      className={`tab-btn ${isActive ? "tab-btn-active" : ""}`}
                      onClick={() => setSelectedTable(table.name)}
                    >
                      <span>{table.name}</span>
                      <span className="tab-count">{table.column_count}</span>
                    </button>
                  );
                })}
              </div>

              <label className="filter-label">
                <span className="sr-only">Filter columns, constraints, and indexes</span>
                <input
                  type="search"
                  className="filter-input"
                  placeholder="Filter columns, constraints, indexes..."
                  value={filterQuery}
                  onChange={(e) => setFilterQuery(e.target.value)}
                />
              </label>
            </div>

            {activeTable && (
              <div
                role="tabpanel"
                aria-label={`Schema details for ${activeTable.name}`}
                className="table-details"
              >
                <div className="detail-block">
                  <h3 className="sub-card-title">
                    Columns ({filteredColumns.length}
                    {normalizedFilter ? ` / ${activeTable.columns.length}` : ""})
                  </h3>
                  {filteredColumns.length === 0 ? (
                    <p className="muted-line">No columns match “{filterQuery}”.</p>
                  ) : (
                    <div className="table-scroll">
                      <table className="schema-table">
                        <thead>
                          <tr>
                            <th scope="col">Column</th>
                            <th scope="col">Type</th>
                            <th scope="col">Flags</th>
                            <th scope="col">Server Default</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredColumns.map((col) => (
                            <tr key={col.name}>
                              <td>
                                <code className="mono-strong">{col.name}</code>
                              </td>
                              <td>
                                <code>{col.type}</code>
                              </td>
                              <td>
                                <div className="flag-row">
                                  {col.primary_key && <span className="tiny-pill">PK</span>}
                                  {col.foreign_keys.length > 0 && (
                                    <span className="tiny-pill">FK</span>
                                  )}
                                  <span className="tiny-pill tiny-pill-muted">
                                    {col.nullable ? "NULL" : "NOT NULL"}
                                  </span>
                                </div>
                              </td>
                              <td>
                                <code>{col.server_default ?? "—"}</code>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="detail-block">
                  <h3 className="sub-card-title">
                    Constraints ({filteredConstraints.length}
                    {normalizedFilter ? ` / ${activeTable.constraints.length}` : ""})
                  </h3>
                  {filteredConstraints.length === 0 ? (
                    <p className="muted-line">No constraints match “{filterQuery}”.</p>
                  ) : (
                    <div className="table-scroll">
                      <table className="schema-table">
                        <thead>
                          <tr>
                            <th scope="col">Name</th>
                            <th scope="col">Type</th>
                            <th scope="col">Definition</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredConstraints.map((c, idx) => (
                            <tr key={`${c.type}-${c.name ?? idx}`}>
                              <td>
                                <code className="mono-strong">{c.name ?? "—"}</code>
                              </td>
                              <td>
                                <span className="tiny-pill">{c.type}</span>
                              </td>
                              <td>
                                <code>{c.definition}</code>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="detail-block">
                  <h3 className="sub-card-title">
                    Indexes ({filteredIndexes.length}
                    {normalizedFilter ? ` / ${activeTable.indexes.length}` : ""})
                  </h3>
                  {filteredIndexes.length === 0 ? (
                    <p className="muted-line">No indexes match “{filterQuery}”.</p>
                  ) : (
                    <div className="table-scroll">
                      <table className="schema-table">
                        <thead>
                          <tr>
                            <th scope="col">Name</th>
                            <th scope="col">Columns</th>
                            <th scope="col">Unique</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredIndexes.map((index) => (
                            <tr key={index.name ?? index.columns.join(",")}>
                              <td>
                                <code className="mono-strong">{index.name ?? "—"}</code>
                              </td>
                              <td>
                                <code>{index.columns.join(", ")}</code>
                              </td>
                              <td>{index.unique ? "Yes" : "No"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
