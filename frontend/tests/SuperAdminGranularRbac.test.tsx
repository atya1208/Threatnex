import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { UsersManagementView } from "../src/features/users/UsersManagementView";

const SUPER_ADMIN: AuthUser = {
  id: "u-sa",
  email: "sa@threatnex.local",
  display_name: "SA User",
  organization_id: "org-1",
  role: "admin",
  is_active: true,
  last_login_at: null,
};

const REGULAR_ADMIN: AuthUser = { ...SUPER_ADMIN, id: "u-adm", email: "adm@threatnex.local" };
const VIEWER: AuthUser = { ...SUPER_ADMIN, id: "u-vw", email: "vw@threatnex.local", role: "viewer" };

function mockUsersApi() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
    const target = String(url);
    if (target.endsWith("/users/roles")) {
      return Promise.resolve(
        new Response(
          JSON.stringify([
            {
              id: "r-1",
              role_key: "super_admin",
              display_name: "Super Admin",
              rank: 100,
              is_system_starter: true,
              is_active: true,
              permissions: [
                { module_key: "system", action_key: "manage_users", allowed: true },
                { module_key: "reporting", action_key: "approve", allowed: true },
              ],
            },
          ]),
          { status: 200 }
        )
      );
    }
    if (target.endsWith("/users/teams")) {
      return Promise.resolve(
        new Response(
          JSON.stringify([{ id: "t-1", name: "Core CTI", description: null, members: [] }]),
          { status: 200 }
        )
      );
    }
    return Promise.resolve(
      new Response(
        JSON.stringify([
          {
            id: "u-sa",
            email: "sa@threatnex.local",
            display_name: "SA User",
            role: "admin",
            organization_id: "org-1",
            is_active: true,
            is_super_admin: true,
            custom_role_id: null,
            last_login_at: null,
            created_at: "2026-12-25T00:00:00Z",
          },
          {
            id: "u-adm",
            email: "adm@threatnex.local",
            display_name: "Admin User",
            role: "admin",
            organization_id: "org-1",
            is_active: true,
            is_super_admin: false,
            custom_role_id: null,
            last_login_at: null,
            created_at: "2026-12-25T00:00:00Z",
          },
        ]),
        { status: 200 }
      )
    );
  });
}

describe("Section 17 Super Admin & Granular RBAC UI", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders Super Admin badge, role matrix toggles enabled for SA, and Teams", async () => {
    mockUsersApi();
    render(<UsersManagementView currentUser={SUPER_ADMIN} csrfToken="csrf-sa" />);

    await waitFor(() => {
      expect(screen.getByText("Super Admin")).toBeTruthy();
      expect(screen.getByText("Roles & Permission Matrix (Section 17)")).toBeTruthy();
      expect(screen.getByText(/Core CTI/i)).toBeTruthy();
    });
    const permBtn = screen.getByRole("button", { name: /system:manage_users/i }) as HTMLButtonElement;
    expect(permBtn.disabled).toBe(false);
  });

  it("keeps role permission matrix read-only for regular Admin", async () => {
    mockUsersApi();
    render(<UsersManagementView currentUser={REGULAR_ADMIN} csrfToken="csrf-adm" />);

    await waitFor(() => {
      expect(
        screen.getByText(/only the designated Super Admin can modify role permission matrices/i)
      ).toBeTruthy();
    });
    const permBtn = screen.getByRole("button", { name: /system:manage_users/i }) as HTMLButtonElement;
    expect(permBtn.disabled).toBe(true);
  });

  it("keeps viewer blocked from viewing or managing members", async () => {
    mockUsersApi();
    render(<UsersManagementView currentUser={VIEWER} csrfToken={null} />);

    await waitFor(() => {
      expect(screen.getByText(/Read-Only Viewer Role:/i)).toBeTruthy();
    });
  });
});
