import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { UsersManagementView } from "../src/features/users/UsersManagementView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ADMIN_USER = {
  id: "u-admin",
  email: "admin@threatnex.local",
  display_name: "Lead Admin",
  role: "admin" as const,
  organization_id: "org-1",
  is_active: true,
  last_login_at: "2026-12-19T06:00:00Z",
};

const ANALYST_USER = {
  id: "u-analyst",
  email: "analyst@threatnex.local",
  display_name: "Analyst One",
  role: "analyst" as const,
  organization_id: "org-1",
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-19T06:00:00Z",
};

describe("THREATNEX M04 UsersManagementView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("blocks member listing cleanly for viewer role", () => {
    render(
      <UsersManagementView
        currentUser={{ ...ADMIN_USER, role: "viewer" }}
        csrfToken="csrf-1"
      />
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Read-Only Viewer Role");
  });

  it("renders members and requires explicit confirmation dialog before role change", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/users") && (!init?.method || init.method === "GET")) {
        return Promise.resolve(mockJsonResponse([ANALYST_USER]));
      }
      if (url.endsWith("/users/u-analyst/role")) {
        const headers = new Headers(init?.headers);
        expect(headers.get("X-CSRF-Token")).toBe("csrf-admin");
        return Promise.resolve(
          mockJsonResponse({
            user: { ...ANALYST_USER, role: "viewer" },
            sessions_revoked: 2,
          })
        );
      }
      return Promise.resolve(mockJsonResponse({}, 404));
    });

    render(<UsersManagementView currentUser={ADMIN_USER} csrfToken="csrf-admin" />);

    await waitFor(() => {
      expect(screen.getByText("Analyst One")).toBeInTheDocument();
    });

    // Change role dropdown -> confirmation dialog appears (no network PATCH yet)
    fireEvent.change(screen.getByLabelText("Role for analyst@threatnex.local"), {
      target: { value: "viewer" },
    });
    expect(screen.getByRole("dialog")).toHaveTextContent("Confirm Member Change");
    // Initial mount loads /users, /users/roles, and /users/teams (zero PATCH yet)
    expect(fetchSpy).toHaveBeenCalledTimes(3);

    // Confirm triggers CSRF-bearing PATCH and reports revoked sessions
    fireEvent.click(screen.getByRole("button", { name: "Confirm Change" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Sessions revoked: 2");
    });
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it("supports cancelling deactivation confirmation dialog without mutating", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(mockJsonResponse([ANALYST_USER]));

    render(<UsersManagementView currentUser={ADMIN_USER} csrfToken="csrf-admin" />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Deactivate" })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Deactivate" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("Deactivate account");

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    // Only the 3 initial GET calls occurred; no mutating request sent
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });
});
