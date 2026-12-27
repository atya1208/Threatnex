import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { FeedsView } from "../src/features/feeds/FeedsView";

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

describe("M12 FeedsView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<FeedsView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to inspect ingested intelligence items and fetch runs/i)
    ).toBeInTheDocument();
  });

  it("renders ingested items safely, shows fetch run health, and triggers CSRF fetch", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
      const target = String(url);
      if (init?.method === "POST" && target.includes("/feeds/fetch-enabled")) {
        return Promise.resolve(
          mockJsonResponse({ runs: [], total_sources_attempted: 1 })
        );
      }
      if (target.includes("/feeds/items")) {
        return Promise.resolve(
          mockJsonResponse({
            items: [
              {
                id: "item-1",
                organization_id: null,
                source_id: "src-1",
                source_name_snapshot: "CISA Advisories",
                external_id: "adv-1",
                canonical_url: "https://www.cisa.gov/news/1",
                title: "Critical Vulnerability Alert",
                summary: "Plain text summary.",
                raw_categories: ["cve"],
                published_at: null,
                collected_at: "2026-12-19T06:48:00Z",
                content_hash: "a".repeat(64),
                epistemic_label: "source_claim",
              },
            ],
            total: 1,
            limit: 50,
            offset: 0,
          })
        );
      }
      if (target.includes("/feeds/runs")) {
        return Promise.resolve(
          mockJsonResponse({
            items: [
              {
                id: "run-1",
                organization_id: null,
                source_id: "src-1",
                triggered_by_user_id: "u-admin",
                status: "rate_limited",
                http_status: 429,
                items_fetched: 0,
                items_created: 0,
                items_skipped: 0,
                duration_ms: 120,
                error_message: "Source rate limited request (HTTP 429).",
                started_at: "2026-12-19T06:47:00Z",
                finished_at: "2026-12-19T06:47:01Z",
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
              id: "src-1",
              name: "CISA Advisories",
              scope: "shared",
              source_type: "rss",
              is_enabled: true,
              last_status: "rate_limited",
            },
          ],
          total: 1,
        })
      );
    });

    render(<FeedsView currentUser={ADMIN_USER} csrfToken="csrf-feed-1" />);

    await waitFor(() => {
      expect(screen.getByText("Critical Vulnerability Alert")).toBeInTheDocument();
    });
    const link = screen.getByRole("link", { name: "Read Article →" });
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("source_claim")).toBeInTheDocument();
    // Switch to Table view to verify table-specific timestamp fallback
    fireEvent.click(screen.getByRole("button", { name: "Table" }));
    expect(screen.getByText(/Published: Not provided/i)).toBeInTheDocument();

    // Open provenance slide-over drawer on row click and verify Save / Investigate / Escape close
    fireEvent.click(screen.getByText("Plain text summary."));
    expect(
      screen.getByRole("dialog", { name: "Intelligence item provenance drawer" })
    ).toBeInTheDocument();
    expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save to Bookmarks/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Investigate in Hunting Room/i })).toBeInTheDocument();
    expect(screen.getAllByText(/IST/i).length).toBeGreaterThanOrEqual(1);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Toggle IST -> UTC and verify calendar filter + Reset Filters
    fireEvent.click(screen.getByRole("button", { name: "Toggle display timezone" }));
    expect(screen.getByRole("button", { name: "Toggle display timezone" })).toHaveTextContent(
      "UTC"
    );
    fireEvent.change(screen.getByLabelText("From date"), { target: { value: "2027-01-01" } });
    expect(screen.getByText("No intelligence items collected yet.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset Filters" }));
    expect(screen.getByText("Critical Vulnerability Alert")).toBeInTheDocument();

    // Switch to Fetch Runs tab
    fireEvent.click(screen.getByRole("tab", { name: /Fetch Runs/i }));
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("rate_limited");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));

    // Switch to Sources Status tab
    fireEvent.click(screen.getByRole("tab", { name: /Sources Status/i }));
    expect(screen.getByRole("cell", { name: "CISA Advisories" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Fetch Enabled" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(
        "Batch fetch finished for 1 enabled source(s)."
      );
    });

    const postCall = fetchMock.mock.calls.find(
      (call) => call[1]?.method === "POST" && String(call[0]).includes("/feeds/fetch-enabled")
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-feed-1");
  });

  it("hides fetch trigger controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({ items: [], total: 0, limit: 50, offset: 0 })
    );

    render(<FeedsView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Read-only viewer access/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Fetch Enabled" })).not.toBeInTheDocument();
  });

  it("sorts items strictly newest-first (2026-12-27 before 2026-11-05)", async () => {
    const baseItem = {
      source_id: "src-1",
      source_name_snapshot: "CISA Advisories",
      canonical_url: "https://www.cisa.gov/advisory/example",
      summary: "Summary",
      content_hash: "abc123",
      raw_categories: [],
      epistemic_label: "source_claim",
      collected_at: "2026-12-27T14:05:00Z",
    };
    const olderItem = {
      ...baseItem,
      id: "item-old",
      title: "Older November Advisory",
      published_at: "2026-11-05T10:00:00Z",
    };
    const newerItem = {
      ...baseItem,
      id: "item-new",
      title: "Latest December Advisory",
      published_at: "2026-12-27T14:00:00Z",
    };
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      const u = String(url);
      if (u.includes("/feeds/items")) {
        return Promise.resolve(
          mockJsonResponse({ items: [olderItem, newerItem], total: 2, limit: 50, offset: 0 })
        );
      }
      return Promise.resolve(mockJsonResponse({ items: [], total: 0, limit: 50, offset: 0 }));
    });

    render(<FeedsView currentUser={ADMIN_USER} csrfToken="csrf-sort" />);

    await waitFor(() => {
      expect(screen.getByText("Latest December Advisory")).toBeInTheDocument();
    });
    const newerEl = screen.getByText("Latest December Advisory");
    const olderEl = screen.getByText("Older November Advisory");
    expect(newerEl.compareDocumentPosition(olderEl) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
