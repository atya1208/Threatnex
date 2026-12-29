import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";

vi.mock("../src/features/auth/CyberIris3D", () => ({
  CyberIris3D: () => <div data-testid="cyber-iris-mock" />,
}));

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("THREATNEX M05 Application Shell & Protected Navigation", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.localStorage?.clear();
    globalThis.location.hash = "";
    document.documentElement.removeAttribute("data-theme");
  });

  it("navigates routes, gates protected routes, and stores zero auth tokens in localStorage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/auth/status")) {
        return Promise.resolve(
          mockJsonResponse({
            configured: true,
            bootstrapped: true,
            authenticated: false,
            user: null,
            csrf_token: null,
          })
        );
      }
      if (url.endsWith("/system/schema")) {
        return Promise.resolve(
          mockJsonResponse({
            app: "THREATNEX",
            version: "0.2.2",
            environment: "test",
            source: "declared_metadata",
            database_config: {
              configured: false,
              dialect: null,
              masked_url: null,
              pool_size: 5,
              max_overflow: 5,
              pool_timeout_seconds: 10,
              pool_recycle_seconds: 1800,
              connect_timeout_seconds: 5,
            },
            migrations: {
              head_revision: "20261219_0003",
              total_revisions: 3,
              live_state: "not_verified_live",
              revisions: [],
            },
            tables: [],
            timestamp_utc: "2026-12-19T06:25:00Z",
            request_id: "req-shell",
          })
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          app: "THREATNEX",
          version: "0.2.2",
          environment: "test",
          status: "ok",
          checks: { config: "ok", database: "not_configured" },
          timestamp_utc: "2026-12-19T06:25:00Z",
          request_id: "req-shell",
        })
      );
    });

    render(<App />);

    // Default route is System Status
    expect(screen.getByRole("heading", { name: "System & Database Status" })).toBeInTheDocument();

    // Protected route Users & Roles prompts sign-in when unauthenticated
    fireEvent.click(screen.getByRole("button", { name: /Users & Roles/i }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Authentication Required" })).toBeInTheDocument();
    });

    // Protected route Audit Log prompts sign-in when unauthenticated
    fireEvent.click(screen.getByRole("button", { name: /Audit Log/i }));
    expect(screen.getByRole("alert")).toHaveTextContent("Audit Log is a protected route");

    // Verify click-to-expand accordion behavior: Admin is open for default route; Analysis starts collapsed
    const analysisTrigger = screen.getByRole("button", { name: /^Analysis$/i });
    const adminTrigger = screen.getByRole("button", { name: /^Admin$/i });
    expect(adminTrigger).toHaveAttribute("aria-expanded", "true");
    expect(analysisTrigger).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("button", { name: /MITRE ATT&CK/i })).toBeNull();

    // Expanding Analysis closes Admin (single open accordion) and shows items including Playbooks
    fireEvent.click(analysisTrigger);
    expect(analysisTrigger).toHaveAttribute("aria-expanded", "true");
    expect(adminTrigger).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: /MITRE ATT&CK/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Playbooks/i })).toBeInTheDocument();

    // Clicking Analysis again collapses it
    fireEvent.click(analysisTrigger);
    expect(analysisTrigger).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("button", { name: /MITRE ATT&CK/i })).toBeNull();

    // Go to Sign In button opens full-viewport split AuthPanel with NO sidebar or authenticated topbar
    fireEvent.click(screen.getByRole("button", { name: "Go to Sign In" }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Sign in to THREATNEX" })).toBeInTheDocument();
    });
    const shell = screen.getByTestId("auth-fullscreen-shell");
    expect(shell).toHaveClass("auth-fullscreen-shell");
    expect(screen.getByTestId("cyber-iris-mock")).toBeInTheDocument();
    const globeLogo = screen.getByTestId("auth-globe-wordmark").querySelector("img");
    expect(globeLogo).toHaveAttribute("src", "/threatnex-crest.svg");
    expect(globeLogo).toHaveAttribute("alt", "THREATNEX");
    expect(screen.queryByRole("navigation", { name: "Module navigation" })).toBeNull();
    expect(screen.getByText("Cyber Threat Intelligence Operations Platform")).toBeInTheDocument();

    // Verify zero auth tokens stored in localStorage
    expect(globalThis.localStorage.length).toBe(1);
    expect(globalThis.localStorage.key(0)).toBe("threatnex-theme");
  });

  it("redirects directly to dashboard after sign-in and hides redundant Authentication nav item", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/status")) {
        return Promise.resolve(
          mockJsonResponse({
            configured: true,
            bootstrapped: true,
            authenticated: false,
            user: null,
            csrf_token: null,
          })
        );
      }
      if (url.endsWith("/auth/login")) {
        return Promise.resolve(
          mockJsonResponse({
            authenticated: true,
            csrf_token: "csrf-redirect-token",
            user: {
              id: "u-admin",
              email: "admin@threatnex.local",
              display_name: "SOC Admin",
              organization_id: "org-1",
              role: "admin",
              is_active: true,
              last_login_at: "2026-12-30T00:00:00Z",
            },
          })
        );
      }
      if (url.endsWith("/auth/logout")) {
        const headers = new Headers(init?.headers);
        expect(headers.get("X-CSRF-Token")).toBe("csrf-redirect-token");
        return Promise.resolve(mockJsonResponse({ authenticated: false, logged_out: true }));
      }
      return Promise.resolve(mockJsonResponse({ items: [], total: 0 }));
    });

    globalThis.location.hash = "#/auth";
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Sign in to THREATNEX" })).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Username or Email"), {
      target: { value: "admin@threatnex.local" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "StrongPassword!123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(globalThis.location.hash).toBe("#/dashboard");
      expect(screen.queryByTestId("auth-fullscreen-shell")).toBeNull();
    });

    // Redundant Authentication item is hidden inside Admin group when authenticated
    const adminTrigger = screen.getByRole("button", { name: /^Admin$/i });
    fireEvent.click(adminTrigger);
    expect(screen.queryByRole("button", { name: /^Authentication$/i })).toBeNull();

    // Topbar user menu Sign Out returns cleanly to #/auth
    fireEvent.click(screen.getByRole("button", { name: "User menu for admin@threatnex.local" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Sign Out" }));

    await waitFor(() => {
      expect(globalThis.location.hash).toBe("#/auth");
      expect(screen.getByTestId("auth-fullscreen-shell")).toBeInTheDocument();
    });
  });
});
