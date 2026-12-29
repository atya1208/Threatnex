import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthPanel } from "../src/features/auth/AuthPanel";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("THREATNEX M03 AuthPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("shows DB Not Configured state honestly when DATABASE_URL is unset", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        configured: false,
        bootstrapped: false,
        authenticated: false,
        user: null,
        csrf_token: null,
      })
    );

    render(<AuthPanel />);

    await waitFor(() => {
      expect(screen.getByText("DB Not Configured")).toBeInTheDocument();
    });
    expect(screen.getByRole("alert")).toHaveTextContent("20261219_0002");
  });

  it("supports login and CSRF-protected logout flow", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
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
            csrf_token: "csrf-live-token-xyz",
            user: {
              id: "u-1",
              email: "analyst@threatnex.local",
              display_name: "Lead Analyst",
              organization_id: "org-1",
              is_active: true,
              last_login_at: "2026-12-19T06:00:00Z",
            },
          })
        );
      }
      if (url.endsWith("/auth/logout")) {
        const headers = new Headers(init?.headers);
        expect(headers.get("X-CSRF-Token")).toBe("csrf-live-token-xyz");
        return Promise.resolve(mockJsonResponse({ authenticated: false, logged_out: true }));
      }
      return Promise.resolve(mockJsonResponse({}, 404));
    });

    render(<AuthPanel />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Sign In" })).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Username or Email"), {
      target: { value: "analyst@threatnex.local" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "StrongPassword!123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(screen.getByText("Signed In")).toBeInTheDocument();
      expect(screen.getByText("Lead Analyst")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Sign Out" }));
    await waitFor(() => {
      expect(screen.getByText("Signed Out")).toBeInTheDocument();
    });
    expect(fetchSpy).toHaveBeenCalledTimes(3);
  });

  it("displays lockout error alert on HTTP 423", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      if (String(input).endsWith("/auth/status")) {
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
      return Promise.resolve(
        mockJsonResponse(
          {
            error: {
              code: "ACCOUNT_LOCKED",
              message: "Account is temporarily locked due to repeated failed sign-in attempts.",
            },
          },
          423
        )
      );
    });

    render(<AuthPanel />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Sign In" })).toBeInTheDocument();
    });
    fireEvent.change(screen.getByLabelText("Username or Email"), {
      target: { value: "analyst@threatnex.local" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "WrongPassword!" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("temporarily locked");
    });
  });

  it("renders one-time bootstrap form when workspace is unbootstrapped", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        configured: true,
        bootstrapped: false,
        authenticated: false,
        user: null,
        csrf_token: null,
      })
    );

    render(<AuthPanel />);
    await waitFor(() => {
      expect(screen.getByText("Setup Required")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Initialize Workspace" })).toBeInTheDocument();
    });
  });

  it("renders single opaque login card, text username/email input, password toggle, zero signup link, and zero drift", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        configured: true,
        bootstrapped: true,
        authenticated: false,
        user: null,
        csrf_token: null,
      })
    );

    const { container } = render(<AuthPanel />);
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Sign in to THREATNEX" })).toBeInTheDocument();
    });

    expect(
      screen.queryByText("Monitor, correlate, and investigate cyber threats with clarity.")
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("complementary", { name: /platform overview/i })).not.toBeInTheDocument();

    const card = screen.getByRole("region", { name: "Sign in to THREATNEX" });
    expect(card).toHaveStyle({ background: "#0f172a", borderRadius: "16px", padding: "28px" });

    const userInput = screen.getByLabelText("Username or Email") as HTMLInputElement;
    expect(userInput.type).toBe("text");
    expect(screen.getByLabelText("Remember this device")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Contact administrator" })).toBeInTheDocument();
    expect(screen.getByText(/THREATNEX v2\.0\.1/i)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /sign up|register/i })).not.toBeInTheDocument();
    expect(container.innerHTML).not.toContain("bg-slate-925");
    expect(window.localStorage.length).toBe(0);

    const pwInput = screen.getByLabelText("Password") as HTMLInputElement;
    expect(pwInput.type).toBe("password");
    fireEvent.click(screen.getByRole("button", { name: "Show password" }));
    expect(pwInput.type).toBe("text");
    fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
    expect(pwInput.type).toBe("password");
  });
});
