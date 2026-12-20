import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

type ArchiveState = "active" | "archived" | "all";
type BookmarkClassification =
  | "tlp_clear"
  | "tlp_green"
  | "tlp_amber"
  | "tlp_amber_strict"
  | "tlp_red"
  | "unclassified";
type BookmarkPriority = "low" | "medium" | "high" | "critical";
type BookmarkEpistemicLabel =
  | "observed_fact"
  | "source_claim"
  | "analyst_assessment"
  | "hypothesis";

interface BookmarkItem {
  id: string;
  organization_id: string;
  record_type: "intel_item" | "certin_advisory";
  source_record_present: boolean;
  title_snapshot: string;
  source_name_snapshot: string;
  original_url_snapshot: string;
  published_at_snapshot: string | null;
  collected_at_snapshot: string;
  tags: string[];
  classification: BookmarkClassification;
  priority: BookmarkPriority;
  folder: string;
  annotation: string | null;
  epistemic_label: BookmarkEpistemicLabel;
  is_archived: boolean;
  archived_at: string | null;
  created_at: string;
}

interface BookmarkFacets {
  total_active: number;
  total_archived: number;
  by_classification: Record<string, number>;
  by_folder: Record<string, number>;
  top_tags: Record<string, number>;
}

interface BookmarksViewProps {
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
  return `Bookmark request failed (HTTP ${status}).`;
}

export function BookmarksView({ currentUser, csrfToken }: BookmarksViewProps) {
  const isMountedRef = useRef(true);
  const canManage = currentUser?.role === "admin" || currentUser?.role === "analyst";

  const [items, setItems] = useState<BookmarkItem[]>([]);
  const [facets, setFacets] = useState<BookmarkFacets>({
    total_active: 0,
    total_archived: 0,
    by_classification: {},
    by_folder: {},
    top_tags: {},
  });

  const [archiveState, setArchiveState] = useState<ArchiveState>("active");
  const [classificationFilter, setClassificationFilter] = useState<"" | BookmarkClassification>("");
  const [priorityFilter, setPriorityFilter] = useState<"" | BookmarkPriority>("");
  const [folderFilter, setFolderFilter] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editTags, setEditTags] = useState("");
  const [editFolder, setEditFolder] = useState("general");
  const [editClassification, setEditClassification] = useState<BookmarkClassification>("tlp_green");
  const [editPriority, setEditPriority] = useState<BookmarkPriority>("medium");
  const [editAnnotation, setEditAnnotation] = useState("");
  const [editEpistemic, setEditEpistemic] = useState<BookmarkEpistemicLabel>("analyst_assessment");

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

  const loadBookmarks = useCallback(async () => {
    if (!currentUser) {
      setItems([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const params = new URLSearchParams({ archive_state: archiveState });
      if (classificationFilter) params.set("classification", classificationFilter);
      if (priorityFilter) params.set("priority", priorityFilter);
      if (folderFilter.trim()) params.set("folder", folderFilter.trim());
      if (tagFilter.trim()) params.set("tag", tagFilter.trim());
      if (searchQuery.trim()) params.set("search", searchQuery.trim());

      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks?${params.toString()}`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        signal: controller.signal,
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      const data = body as { items: BookmarkItem[]; facets: BookmarkFacets };
      if (!isMountedRef.current) return;
      setItems(data.items);
      setFacets(data.facets);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Bookmarks request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load bookmarks."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, archiveState, classificationFilter, priorityFilter, folderFilter, tagFilter, searchQuery]);

  useEffect(() => {
    void loadBookmarks();
  }, [loadBookmarks]);

  const startEdit = (bm: BookmarkItem) => {
    setEditingId(bm.id);
    setEditTags(bm.tags.join(", "));
    setEditFolder(bm.folder);
    setEditClassification(bm.classification);
    setEditPriority(bm.priority);
    setEditAnnotation(bm.annotation ?? "");
    setEditEpistemic(bm.epistemic_label);
  };

  const handleSaveEdit = async (event: FormEvent) => {
    event.preventDefault();
    if (!editingId || !csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to edit bookmarks.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks/${editingId}`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          tags: editTags
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
          folder: editFolder,
          classification: editClassification,
          priority: editPriority,
          annotation: editAnnotation.trim() || null,
          epistemic_label: editEpistemic,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setEditingId(null);
      setNotice("Bookmark updated.");
      await loadBookmarks();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update bookmark.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleToggleArchive = async (bm: BookmarkItem) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to archive bookmarks.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks/${bm.id}`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ is_archived: !bm.is_archived }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice(bm.is_archived ? "Bookmark restored." : "Bookmark archived.");
      await loadBookmarks();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update archive state.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to delete bookmarks.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks/${id}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Bookmark deleted.");
      await loadBookmarks();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete bookmark.");
    } finally {
      if (isMountedRef.current) setBusy(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="bookmarks-heading">
      <div className="status-header">
        <div>
          <h2 id="bookmarks-heading" className="panel-title">
            Intelligence Bookmark &amp; Archive (M18)
          </h2>
          <p className="panel-subtitle">
            Org-private curated intelligence snapshots with TLP classification, tags, folders,
            annotations, and archive lifecycle. Original provenance snapshots stay immutable.
          </p>
        </div>
        {currentUser && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadBookmarks()}
            disabled={loading}
          >
            {loading ? "Loading..." : "Refresh"}
          </button>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to view your organization&apos;s bookmarks and archive.</p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Bookmark Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <>
          <div className="meta-grid" aria-label="Bookmark counts">
            <div className="meta-item">
              <dt>Active Bookmarks</dt>
              <dd>{facets.total_active}</dd>
            </div>
            <div className="meta-item">
              <dt>Archived</dt>
              <dd>{facets.total_archived}</dd>
            </div>
            <div className="meta-item">
              <dt>Folders</dt>
              <dd>{Object.keys(facets.by_folder).length}</dd>
            </div>
            <div className="meta-item">
              <dt>Unique Tags</dt>
              <dd>{Object.keys(facets.top_tags).length}</dd>
            </div>
          </div>

          <div className="action-row" role="tablist" aria-label="Archive state tabs">
            {(["active", "archived", "all"] as ArchiveState[]).map((st) => (
              <button
                key={st}
                type="button"
                role="tab"
                aria-selected={archiveState === st}
                className={
                  archiveState === st ? "action-btn" : "action-btn action-btn-secondary"
                }
                onClick={() => setArchiveState(st)}
              >
                {st === "active" ? "Active" : st === "archived" ? "Archived" : "All"}
              </button>
            ))}
          </div>

          <div className="filter-row">
            <label className="form-field">
              <span>Classification</span>
              <select
                className="filter-input"
                value={classificationFilter}
                onChange={(e) =>
                  setClassificationFilter(e.target.value as "" | BookmarkClassification)
                }
              >
                <option value="">All TLP levels</option>
                <option value="tlp_clear">tlp_clear</option>
                <option value="tlp_green">tlp_green</option>
                <option value="tlp_amber">tlp_amber</option>
                <option value="tlp_amber_strict">tlp_amber_strict</option>
                <option value="tlp_red">tlp_red</option>
                <option value="unclassified">unclassified</option>
              </select>
            </label>

            <label className="form-field">
              <span>Priority</span>
              <select
                className="filter-input"
                value={priorityFilter}
                onChange={(e) => setPriorityFilter(e.target.value as "" | BookmarkPriority)}
              >
                <option value="">All priorities</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </label>

            <label className="form-field">
              <span>Folder</span>
              <input
                type="text"
                className="filter-input"
                value={folderFilter}
                onChange={(e) => setFolderFilter(e.target.value)}
                placeholder="general, hunting..."
              />
            </label>

            <label className="form-field">
              <span>Tag</span>
              <input
                type="text"
                className="filter-input"
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                placeholder="ransomware, cve..."
              />
            </label>

            <label className="form-field">
              <span>Search</span>
              <input
                type="text"
                className="filter-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Title, source, annotation..."
              />
            </label>
          </div>

          {items.length === 0 ? (
            <p className="muted-line">No bookmarks match the current tab and filters.</p>
          ) : (
            <ul className="revision-list">
              {items.map((bm) => {
                const href = safeExternalUrl(bm.original_url_snapshot);
                const isEditing = editingId === bm.id;
                return (
                  <li key={bm.id} className="revision-item">
                    <div className="revision-top">
                      <span className="tiny-pill">{bm.record_type}</span>
                      <span className="tiny-pill">{bm.classification}</span>
                      <span className="tiny-pill tiny-pill-muted">{bm.priority}</span>
                      <span className="tiny-pill tiny-pill-muted">{bm.folder}</span>
                      <span className="epistemic-badge epistemic-assessment">
                        {bm.epistemic_label}
                      </span>
                      {bm.is_archived && <span className="tiny-pill">archived</span>}
                      {!bm.source_record_present && (
                        <span className="tiny-pill tiny-pill-muted">source removed (snapshot kept)</span>
                      )}
                    </div>

                    <div>
                      {href ? (
                        <a
                          href={href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mono-strong"
                        >
                          {bm.title_snapshot}
                        </a>
                      ) : (
                        <span className="mono-strong">{bm.title_snapshot}</span>
                      )}
                    </div>

                    <div className="revision-meta">
                      Source: {bm.source_name_snapshot} · Published:{" "}
                      {bm.published_at_snapshot ?? "Not provided"} · Collected:{" "}
                      {bm.collected_at_snapshot}
                    </div>

                    {bm.tags.length > 0 && (
                      <div className="flag-row">
                        {bm.tags.map((t) => (
                          <span key={t} className="tiny-pill tiny-pill-muted">
                            #{t}
                          </span>
                        ))}
                      </div>
                    )}

                    {bm.annotation && <p className="revision-desc">{bm.annotation}</p>}

                    {canManage && !isEditing && (
                      <div className="action-row">
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => startEdit(bm)}
                          disabled={busy}
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => void handleToggleArchive(bm)}
                          disabled={busy}
                        >
                          {bm.is_archived ? "Restore" : "Archive"}
                        </button>
                        <button
                          type="button"
                          className="action-btn action-btn-secondary"
                          onClick={() => void handleDelete(bm.id)}
                          disabled={busy}
                        >
                          Delete
                        </button>
                      </div>
                    )}

                    {canManage && isEditing && (
                      <form className="sub-card auth-form" onSubmit={(e) => void handleSaveEdit(e)}>
                        <div className="filter-row">
                          <label className="form-field">
                            <span>Folder</span>
                            <input
                              type="text"
                              className="filter-input"
                              value={editFolder}
                              onChange={(e) => setEditFolder(e.target.value)}
                              required
                            />
                          </label>
                          <label className="form-field">
                            <span>Classification</span>
                            <select
                              className="filter-input"
                              value={editClassification}
                              onChange={(e) =>
                                setEditClassification(e.target.value as BookmarkClassification)
                              }
                            >
                              <option value="tlp_clear">tlp_clear</option>
                              <option value="tlp_green">tlp_green</option>
                              <option value="tlp_amber">tlp_amber</option>
                              <option value="tlp_amber_strict">tlp_amber_strict</option>
                              <option value="tlp_red">tlp_red</option>
                              <option value="unclassified">unclassified</option>
                            </select>
                          </label>
                          <label className="form-field">
                            <span>Priority</span>
                            <select
                              className="filter-input"
                              value={editPriority}
                              onChange={(e) =>
                                setEditPriority(e.target.value as BookmarkPriority)
                              }
                            >
                              <option value="low">low</option>
                              <option value="medium">medium</option>
                              <option value="high">high</option>
                              <option value="critical">critical</option>
                            </select>
                          </label>
                          <label className="form-field">
                            <span>Epistemic Label</span>
                            <select
                              className="filter-input"
                              value={editEpistemic}
                              onChange={(e) =>
                                setEditEpistemic(e.target.value as BookmarkEpistemicLabel)
                              }
                            >
                              <option value="observed_fact">observed_fact</option>
                              <option value="source_claim">source_claim</option>
                              <option value="analyst_assessment">analyst_assessment</option>
                              <option value="hypothesis">hypothesis</option>
                            </select>
                          </label>
                        </div>
                        <label className="form-field">
                          <span>Tags (comma-separated, max 20)</span>
                          <input
                            type="text"
                            className="filter-input"
                            value={editTags}
                            onChange={(e) => setEditTags(e.target.value)}
                          />
                        </label>
                        <label className="form-field">
                          <span>Analyst Annotation</span>
                          <textarea
                            className="filter-input"
                            rows={2}
                            value={editAnnotation}
                            onChange={(e) => setEditAnnotation(e.target.value)}
                          />
                        </label>
                        <div className="action-row">
                          <button type="submit" className="action-btn" disabled={busy}>
                            Save Changes
                          </button>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => setEditingId(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
