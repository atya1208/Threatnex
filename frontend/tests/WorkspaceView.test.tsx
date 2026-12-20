import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { WorkspaceView } from "../src/features/workspace/WorkspaceView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ANALYST_USER: AuthUser = {
  id: "u-analyst",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

const VIEWER_USER: AuthUser = {
  id: "u-viewer",
  email: "viewer@threatnex.local",
  display_name: "Viewer",
  organization_id: "org-1",
  role: "viewer",
  is_active: true,
  last_login_at: null,
};

describe("M07 WorkspaceView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<WorkspaceView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to access organization tasks and analyst notes/i)
    ).toBeInTheDocument();
  });

  it("loads tasks and epistemic notes and submits CSRF-bearing create requests", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
      const target = String(url);
      if (init?.method === "POST" && target.includes("/workspace/tasks")) {
        return Promise.resolve(
          mockJsonResponse(
            {
              id: "task-2",
              organization_id: "org-1",
              owner_user_id: "u-analyst",
              title: "Isolate host",
              description: null,
              status: "todo",
              priority: "high",
              due_at: null,
              created_at: "2026-12-19T06:35:00Z",
              updated_at: "2026-12-19T06:35:00Z",
            },
            201
          )
        );
      }
      if (target.includes("/workspace/tasks")) {
        return Promise.resolve(
          mockJsonResponse({
            items: [
              {
                id: "task-1",
                organization_id: "org-1",
                owner_user_id: "u-analyst",
                title: "Verify proxy logs",
                description: "Check outbound TLS SNI",
                status: "in_progress",
                priority: "critical",
                due_at: null,
                created_at: "2026-12-19T06:30:00Z",
                updated_at: "2026-12-19T06:30:00Z",
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          })
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [
            {
              id: "note-1",
              organization_id: "org-1",
              author_user_id: "u-analyst",
              task_id: "task-1",
              title: "Beacon interval",
              content: "Consistent 60s callback observed.",
              epistemic_label: "observed_fact",
              created_at: "2026-12-19T06:31:00Z",
              updated_at: "2026-12-19T06:31:00Z",
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        })
      );
    });

    render(<WorkspaceView currentUser={ANALYST_USER} csrfToken="csrf-ws-1" />);

    await waitFor(() => {
      expect(screen.getAllByText("Verify proxy logs").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText("Beacon interval")).toBeInTheDocument();
    expect(screen.getAllByText("Observed Fact").length).toBeGreaterThanOrEqual(1);

    fireEvent.change(screen.getByLabelText("Task Title"), { target: { value: "Isolate host" } });
    fireEvent.click(screen.getByRole("button", { name: "Add Task" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Task created.");
    });

    const postCall = fetchMock.mock.calls.find(
      (call) => call[1]?.method === "POST" && String(call[0]).includes("/workspace/tasks")
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-ws-1");
  });

  it("renders read-only workspace view for viewer role without create forms", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      if (String(url).includes("/workspace/tasks")) {
        return Promise.resolve(mockJsonResponse({ items: [], total: 0, limit: 50, offset: 0 }));
      }
      return Promise.resolve(mockJsonResponse({ items: [], total: 0, limit: 50, offset: 0 }));
    });

    render(<WorkspaceView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Read-only viewer access/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Add Task" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save Note" })).not.toBeInTheDocument();
  });

  it("displays error alert when workspace API fails", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse({ detail: "db down" }, 503));

    render(<WorkspaceView currentUser={ANALYST_USER} csrfToken="csrf-e" />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("db down");
    });
  });
});
