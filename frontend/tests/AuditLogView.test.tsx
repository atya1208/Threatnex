import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuditLogView } from "../src/features/audit/AuditLogView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ADMIN_USER = {
  id: "u-admin",
  email: "admin@threatnex.local",
  display_name: "Admin",
  role: "admin" as const,
  organization_id: "org-1",
  is_active: true,
  last_login_at: null,
};

describe("THREATNEX M08 AuditLogView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("blocks non-admin roles with honest alert", () => {
    render(<AuditLogView currentUser={{ ...ADMIN_USER, role: "analyst" }} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Admin Access Required");
  });

  it("renders redacted events, supports filters and pagination", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        items: [
          {
            id: "ev-1",
            organization_id: "org-1",
            actor_user_id: "u-admin",
            action: "user.role_changed",
            target_type: "user",
            target_id: "u-2",
            details: { old_role: "admin", new_role: "analyst", password: "[REDACTED]" },
            created_at: "2026-12-19T06:20:00Z",
          },
        ],
        total: 30,
        limit: 25,
        offset: 0,
        has_more: true,
      })
    );

    render(<AuditLogView currentUser={ADMIN_USER} />);

    await waitFor(() => {
      expect(screen.getByText("user.role_changed")).toBeInTheDocument();
      expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
      expect(screen.getByText(/Showing 1 of 30/)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "user.invited" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply Filters" }));

    await waitFor(() => {
      expect(String(fetchSpy.mock.calls[fetchSpy.mock.calls.length - 1][0])).toContain(
        "action=user.invited"
      );
    });
  });

  it("shows empty state and error alert cleanly", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      mockJsonResponse({ items: [], total: 0, limit: 25, offset: 0, has_more: false })
    );
    render(<AuditLogView currentUser={ADMIN_USER} />);
    await waitFor(() => {
      expect(screen.getByText("No audit events match the current filters.")).toBeInTheDocument();
    });

    cleanup();
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("Offline"));
    render(<AuditLogView currentUser={ADMIN_USER} />);
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Audit Log Error");
    });
  });
});
