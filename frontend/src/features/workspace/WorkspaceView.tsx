import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

export type TaskStatus = "todo" | "in_progress" | "blocked" | "done";
export type TaskPriority = "low" | "medium" | "high" | "critical";
export type EpistemicLabel =
  | "observed_fact"
  | "source_claim"
  | "analyst_assessment"
  | "hypothesis";

interface AnalystTask {
  id: string;
  organization_id: string;
  owner_user_id: string;
  title: string;
  description: string | null;
  status: TaskStatus;
  priority: TaskPriority;
  due_at: string | null;
  created_at: string;
  updated_at: string;
}

interface AnalystNote {
  id: string;
  organization_id: string;
  author_user_id: string;
  task_id: string | null;
  title: string;
  content: string;
  epistemic_label: EpistemicLabel;
  created_at: string;
  updated_at: string;
}

interface WorkspaceViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

const EPISTEMIC_LABELS: Record<EpistemicLabel, { label: string; className: string }> = {
  observed_fact: { label: "Observed Fact", className: "epistemic-badge epistemic-fact" },
  source_claim: { label: "Source Claim", className: "epistemic-badge epistemic-claim" },
  analyst_assessment: {
    label: "Analyst Assessment",
    className: "epistemic-badge epistemic-assessment",
  },
  hypothesis: { label: "Hypothesis", className: "epistemic-badge epistemic-hypothesis" },
};

function canManageWorkspace(user: AuthUser | null): boolean {
  return user?.role === "admin" || user?.role === "analyst";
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
  return `Workspace request failed (HTTP ${status}).`;
}

export function WorkspaceView({ currentUser, csrfToken }: WorkspaceViewProps) {
  const isMountedRef = useRef(true);
  const canEdit = canManageWorkspace(currentUser);

  const [tasks, setTasks] = useState<AnalystTask[]>([]);
  const [notes, setNotes] = useState<AnalystNote[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState<"" | TaskStatus>("");
  const [priorityFilter, setPriorityFilter] = useState<"" | TaskPriority>("");
  const [epistemicFilter, setEpistemicFilter] = useState<"" | EpistemicLabel>("");

  // Task form
  const [taskTitle, setTaskTitle] = useState("");
  const [taskDescription, setTaskDescription] = useState("");
  const [taskPriority, setTaskPriority] = useState<TaskPriority>("medium");

  // Note form
  const [noteTitle, setNoteTitle] = useState("");
  const [noteContent, setNoteContent] = useState("");
  const [noteEpistemic, setNoteEpistemic] = useState<EpistemicLabel>("observed_fact");
  const [noteTaskId, setNoteTaskId] = useState("");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadWorkspace = useCallback(async () => {
    if (!currentUser) {
      setTasks([]);
      setNotes([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

    try {
      const taskParams = new URLSearchParams();
      if (statusFilter) taskParams.set("status", statusFilter);
      if (priorityFilter) taskParams.set("priority", priorityFilter);
      const noteParams = new URLSearchParams();
      if (epistemicFilter) noteParams.set("epistemic_label", epistemicFilter);

      const taskUrl = `${apiBaseUrl}/workspace/tasks${taskParams.size ? `?${taskParams}` : ""}`;
      const noteUrl = `${apiBaseUrl}/workspace/notes${noteParams.size ? `?${noteParams}` : ""}`;

      const [tasksResp, notesResp] = await Promise.all([
        globalThis.fetch(taskUrl, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
        globalThis.fetch(noteUrl, {
          method: "GET",
          headers: { Accept: "application/json" },
          credentials: "include",
          signal: controller.signal,
        }),
      ]);

      if (!tasksResp.ok) {
        const errBody = await tasksResp.json().catch(() => null);
        throw new Error(extractApiError(errBody, tasksResp.status));
      }
      if (!notesResp.ok) {
        const errBody = await notesResp.json().catch(() => null);
        throw new Error(extractApiError(errBody, notesResp.status));
      }

      const tasksData = (await tasksResp.json()) as { items: AnalystTask[] };
      const notesData = (await notesResp.json()) as { items: AnalystNote[] };
      if (!isMountedRef.current) return;
      setTasks(tasksData.items);
      setNotes(notesData.items);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(
        err instanceof DOMException && err.name === "AbortError"
          ? "Workspace request timed out."
          : err instanceof Error
            ? err.message
            : "Unable to load analyst workspace."
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, statusFilter, priorityFilter, epistemicFilter]);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  const handleCreateTask = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to create tasks.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/workspace/tasks`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          title: taskTitle,
          description: taskDescription.trim() || null,
          priority: taskPriority,
          status: "todo",
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setTaskTitle("");
      setTaskDescription("");
      setTaskPriority("medium");
      setNotice("Task created.");
      await loadWorkspace();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to create task.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleTaskStatusChange = async (taskId: string, nextStatus: TaskStatus) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to update tasks.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/workspace/tasks/${taskId}`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ status: nextStatus }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNotice("Task status updated.");
      await loadWorkspace();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to update task.");
    }
  };

  const handleDeleteTask = async (taskId: string) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to delete tasks.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/workspace/tasks/${taskId}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Task deleted.");
      await loadWorkspace();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete task.");
    }
  };

  const handleCreateNote = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to save notes.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/workspace/notes`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          title: noteTitle,
          content: noteContent,
          epistemic_label: noteEpistemic,
          task_id: noteTaskId || null,
        }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) throw new Error(extractApiError(body, resp.status));
      if (!isMountedRef.current) return;
      setNoteTitle("");
      setNoteContent("");
      setNoteEpistemic("observed_fact");
      setNoteTaskId("");
      setNotice("Note saved.");
      await loadWorkspace();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save note.");
    } finally {
      if (isMountedRef.current) setSaving(false);
    }
  };

  const handleDeleteNote = async (noteId: string) => {
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to delete notes.");
      return;
    }
    setErrorMessage(null);
    setNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/workspace/notes/${noteId}`, {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => null);
        throw new Error(extractApiError(body, resp.status));
      }
      if (!isMountedRef.current) return;
      setNotice("Note deleted.");
      await loadWorkspace();
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete note.");
    }
  };

  return (
    <section className="status-card" aria-labelledby="workspace-heading">
      <div className="status-header">
        <div>
          <h2 id="workspace-heading" className="panel-title">
            Analyst Workspace (M07)
          </h2>
          <p className="panel-subtitle">
            Org-scoped analyst tasks and epistemic notes protected by RBAC, CSRF, and fail-closed
            PostgreSQL RLS.
          </p>
        </div>
        {currentUser && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadWorkspace()}
            disabled={loading}
          >
            {loading ? "Loading..." : "Refresh Workspace"}
          </button>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">Sign in to access organization tasks and analyst notes.</p>
      )}

      {currentUser && !canEdit && (
        <p className="muted-line">
          Read-only viewer access: you can inspect tasks and notes, but analyst or admin role is
          required to make changes.
        </p>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Workspace Error:</strong> {errorMessage}
        </div>
      )}

      {notice && (
        <div className="ok-box" role="status">
          {notice}
        </div>
      )}

      {currentUser && (
        <div className="summary-split">
          {/* Tasks Column */}
          <div className="sub-card">
            <h3 className="sub-card-title">Tasks</h3>

            <div className="filter-row">
              <label className="form-field">
                <span>Status Filter</span>
                <select
                  className="filter-input"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as "" | TaskStatus)}
                >
                  <option value="">All statuses</option>
                  <option value="todo">todo</option>
                  <option value="in_progress">in_progress</option>
                  <option value="blocked">blocked</option>
                  <option value="done">done</option>
                </select>
              </label>

              <label className="form-field">
                <span>Priority Filter</span>
                <select
                  className="filter-input"
                  value={priorityFilter}
                  onChange={(e) => setPriorityFilter(e.target.value as "" | TaskPriority)}
                >
                  <option value="">All priorities</option>
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
              </label>
            </div>

            {canEdit && (
              <form className="auth-form" onSubmit={(e) => void handleCreateTask(e)}>
                <label className="form-field">
                  <span>Task Title</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={taskTitle}
                    onChange={(e) => setTaskTitle(e.target.value)}
                    placeholder="Triage suspicious outbound beacon"
                    maxLength={200}
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Task Description</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={taskDescription}
                    onChange={(e) => setTaskDescription(e.target.value)}
                    placeholder="Optional investigation context"
                    maxLength={4000}
                  />
                </label>
                <div className="action-row">
                  <label className="form-field">
                    <span>Priority</span>
                    <select
                      className="filter-input compact-select"
                      value={taskPriority}
                      onChange={(e) => setTaskPriority(e.target.value as TaskPriority)}
                    >
                      <option value="low">low</option>
                      <option value="medium">medium</option>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                    </select>
                  </label>
                  <button type="submit" className="action-btn" disabled={saving}>
                    Add Task
                  </button>
                </div>
              </form>
            )}

            {loading && tasks.length === 0 ? (
              <p className="muted-line">Loading tasks...</p>
            ) : tasks.length === 0 ? (
              <p className="muted-line">No tasks match the current filters.</p>
            ) : (
              <ul className="revision-list">
                {tasks.map((task) => (
                  <li key={task.id} className="revision-item">
                    <div className="revision-top">
                      <span className="mono-strong">{task.title}</span>
                      <span className="tiny-pill">{task.priority}</span>
                    </div>
                    {task.description && <p className="revision-desc">{task.description}</p>}
                    <div className="action-row">
                      {canEdit ? (
                        <>
                          <select
                            aria-label={`Status for ${task.title}`}
                            className="filter-input compact-select"
                            value={task.status}
                            onChange={(e) =>
                              void handleTaskStatusChange(task.id, e.target.value as TaskStatus)
                            }
                          >
                            <option value="todo">todo</option>
                            <option value="in_progress">in_progress</option>
                            <option value="blocked">blocked</option>
                            <option value="done">done</option>
                          </select>
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => void handleDeleteTask(task.id)}
                          >
                            Delete Task
                          </button>
                        </>
                      ) : (
                        <span className="tiny-pill tiny-pill-muted">{task.status}</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Notes Column */}
          <div className="sub-card">
            <h3 className="sub-card-title">Epistemic Notes</h3>

            <label className="form-field">
              <span>Epistemic Filter</span>
              <select
                className="filter-input"
                value={epistemicFilter}
                onChange={(e) => setEpistemicFilter(e.target.value as "" | EpistemicLabel)}
              >
                <option value="">All labels</option>
                <option value="observed_fact">Observed Fact</option>
                <option value="source_claim">Source Claim</option>
                <option value="analyst_assessment">Analyst Assessment</option>
                <option value="hypothesis">Hypothesis</option>
              </select>
            </label>

            {canEdit && (
              <form className="auth-form" onSubmit={(e) => void handleCreateNote(e)}>
                <label className="form-field">
                  <span>Note Title</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={noteTitle}
                    onChange={(e) => setNoteTitle(e.target.value)}
                    placeholder="Initial beacon observation"
                    maxLength={200}
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Note Content</span>
                  <textarea
                    className="filter-input"
                    rows={3}
                    value={noteContent}
                    onChange={(e) => setNoteContent(e.target.value)}
                    placeholder="Separate raw facts from claims and hypotheses..."
                    maxLength={10000}
                    required
                  />
                </label>
                <div className="filter-row">
                  <label className="form-field">
                    <span>Epistemic Label</span>
                    <select
                      className="filter-input"
                      value={noteEpistemic}
                      onChange={(e) => setNoteEpistemic(e.target.value as EpistemicLabel)}
                    >
                      <option value="observed_fact">Observed Fact</option>
                      <option value="source_claim">Source Claim</option>
                      <option value="analyst_assessment">Analyst Assessment</option>
                      <option value="hypothesis">Hypothesis</option>
                    </select>
                  </label>
                  <label className="form-field">
                    <span>Linked Task</span>
                    <select
                      className="filter-input"
                      value={noteTaskId}
                      onChange={(e) => setNoteTaskId(e.target.value)}
                    >
                      <option value="">None</option>
                      {tasks.map((task) => (
                        <option key={task.id} value={task.id}>
                          {task.title}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <button type="submit" className="action-btn" disabled={saving}>
                  Save Note
                </button>
              </form>
            )}

            {loading && notes.length === 0 ? (
              <p className="muted-line">Loading notes...</p>
            ) : notes.length === 0 ? (
              <p className="muted-line">No notes recorded for the selected epistemic label.</p>
            ) : (
              <ul className="revision-list">
                {notes.map((note) => {
                  const badge = EPISTEMIC_LABELS[note.epistemic_label];
                  return (
                    <li key={note.id} className="revision-item">
                      <div className="revision-top">
                        <span className="mono-strong">{note.title}</span>
                        <span className={badge.className}>{badge.label}</span>
                      </div>
                      <p className="revision-desc">{note.content}</p>
                      <div className="action-row">
                        <span className="revision-meta">{note.created_at}</span>
                        {canEdit && (
                          <button
                            type="button"
                            className="action-btn action-btn-secondary"
                            onClick={() => void handleDeleteNote(note.id)}
                          >
                            Delete Note
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
