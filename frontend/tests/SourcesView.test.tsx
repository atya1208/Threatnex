import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { SourcesView } from "../src/features/sources/SourcesView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ADMIN_USER: AuthUser = {
  id: "u-admin",
  email: "admin@threatnex.local",
  display_name: "Admin",
  organization_id: "org-1",
  role: "admin",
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

const SAMPLE_SOURCE = {
  id: "src-1",
  organization_id: null,
  scope: "shared" as const,
  name: "CISA Advisories & KEV",
  url: "https://www.cisa.gov/cybersecurity-advisories/all.xml",
  source_type: "rss" as const,
  category: "cert_advisory" as const,
  region: "global",
  is_enabled: true,
  poll_interval_minutes: 120,
  reliability_tier: "A_completely_reliable" as const,
  reliability_notes: "Official advisories",
  last_fetched_at: null,
  last_status: "never_fetched" as const,
  last_error: null,
  created_by_user_id: "u-admin",
  created_at: "2026-12-19T06:42:00Z",
  updated_at: "2026-12-19T06:42:00Z",
};

describe("M11 SourcesView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<SourcesView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to inspect or manage intelligence sources/i)).toBeInTheDocument();
  });

  it("renders sources with Admiralty tier badge, honest Never fetched state, and toggles via CSRF", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "PATCH") {
        return Promise.resolve(mockJsonResponse({ ...SAMPLE_SOURCE, is_enabled: false }));
      }
      return Promise.resolve(mockJsonResponse({ items: [SAMPLE_SOURCE], total: 1, limit: 50, offset: 0 }));
    });

    render(<SourcesView currentUser={ADMIN_USER} csrfToken="csrf-src-1" />);

    await waitFor(() => {
      expect(screen.getByText("CISA Advisories & KEV")).toBeInTheDocument();
    });
    expect(screen.getAllByText("Never fetched").length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("A — Completely Reliable");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));

    fireEvent.click(screen.getByRole("button", { name: "Disable" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("CISA Advisories & KEV disabled.");
    });

    const patchCall = fetchMock.mock.calls.find((call) => call[1]?.method === "PATCH");
    expect(patchCall).toBeTruthy();
    const headers = patchCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-src-1");
  });

  it("shows SSRF validation error from backend cleanly", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "POST") {
        return Promise.resolve(
          mockJsonResponse(
            { detail: "URL rejected by SSRF guard: Outbound IP literal is blocked." },
            422
          )
        );
      }
      return Promise.resolve(mockJsonResponse({ items: [], total: 0, limit: 50, offset: 0 }));
    });

    render(<SourcesView currentUser={ADMIN_USER} csrfToken="csrf-src-2" />);
    await waitFor(() => {
      expect(screen.getByLabelText("Source Name")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Source Name"), { target: { value: "Bad Local" } });
    fireEvent.change(screen.getByLabelText("Feed URL (SSRF-guarded)"), {
      target: { value: "http://127.0.0.1/feed.xml" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Source" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("URL rejected by SSRF guard");
    });
  });

  it("renders read-only mode for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({ items: [SAMPLE_SOURCE], total: 1, limit: 50, offset: 0 })
    );

    render(<SourcesView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Read-only viewer access/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Add Source" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Seed Public Presets" })).not.toBeInTheDocument();
  });
});
