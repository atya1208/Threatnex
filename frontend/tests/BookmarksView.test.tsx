import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { BookmarksView } from "../src/features/bookmarks/BookmarksView";
import { QuickBookmarkButton } from "../src/features/bookmarks/QuickBookmarkButton";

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

const SAMPLE_BOOKMARKS = {
  items: [
    {
      id: "bm-1",
      organization_id: "org-1",
      record_type: "intel_item",
      source_record_present: false,
      title_snapshot: "Saved Zero-Day Advisory",
      source_name_snapshot: "CISA KEV",
      original_url_snapshot: "https://www.cisa.gov/kev/1",
      published_at_snapshot: null,
      collected_at_snapshot: "2026-12-19T10:00:00Z",
      tags: ["zeroday", "kev"],
      classification: "tlp_amber",
      priority: "high",
      folder: "hunting",
      annotation: "Verify perimeter exposure.",
      epistemic_label: "analyst_assessment",
      is_archived: false,
      archived_at: null,
      created_at: "2026-12-19T10:05:00Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  facets: {
    total_active: 1,
    total_archived: 2,
    by_classification: { tlp_amber: 1 },
    by_folder: { hunting: 1 },
    top_tags: { zeroday: 1, kev: 1 },
  },
};

describe("M18 BookmarksView & QuickBookmarkButton", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<BookmarksView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to view your organization/i)).toBeInTheDocument();
  });

  it("renders snapshots safely and archives via CSRF PATCH", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes("/bookmarks/bm-1") && init?.method === "PATCH") {
        return Promise.resolve(
          mockJsonResponse({
            ...SAMPLE_BOOKMARKS.items[0],
            is_archived: true,
            archived_at: "2026-12-19T11:00:00Z",
          })
        );
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_BOOKMARKS));
    });

    render(<BookmarksView currentUser={ANALYST_USER} csrfToken="csrf-m18" />);

    await waitFor(() => {
      expect(screen.getByText("Saved Zero-Day Advisory")).toBeInTheDocument();
    });

    const link = screen.getByRole("link", { name: "Saved Zero-Day Advisory" });
    expect(link).toHaveAttribute("href", "https://www.cisa.gov/kev/1");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText(/Published: Not provided/i)).toBeInTheDocument();
    expect(screen.getByText(/source removed \(snapshot kept\)/i)).toBeInTheDocument();
    expect(screen.getByText("#zeroday")).toBeInTheDocument();
    expect(screen.getAllByText("tlp_amber").length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole("button", { name: "Archive" }));
    await waitFor(() => {
      const patchCall = fetchSpy.mock.calls.find(
        ([u, i]) => String(u).includes("/bookmarks/bm-1") && i?.method === "PATCH"
      );
      expect(patchCall).toBeDefined();
      const headers = (patchCall?.[1]?.headers ?? {}) as Record<string, string>;
      expect(headers["X-CSRF-Token"]).toBe("csrf-m18");
    });
  });

  it("hides curation controls for viewers and handles QuickBookmarkButton 201 / 409", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(SAMPLE_BOOKMARKS));

    render(<BookmarksView currentUser={VIEWER_USER} csrfToken="csrf-v" />);
    await waitFor(() => {
      expect(screen.getByText("Saved Zero-Day Advisory")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Archive" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();

    cleanup();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(mockJsonResponse({ id: "b1" }, 201))
      .mockResolvedValueOnce(mockJsonResponse({ detail: "exists" }, 409));

    const { rerender } = render(
      <QuickBookmarkButton
        recordType="intel_item"
        recordId="i-1"
        csrfToken="csrf-ok"
        canManage={true}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: "Bookmark" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Bookmarked" })).toBeDisabled();
    });

    rerender(
      <QuickBookmarkButton
        recordType="certin_advisory"
        recordId="c-1"
        csrfToken="csrf-ok"
        canManage={true}
      />
    );
    // Remount fresh component for 409 check
    cleanup();
    render(
      <QuickBookmarkButton
        recordType="certin_advisory"
        recordId="c-1"
        csrfToken="csrf-ok"
        canManage={true}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: "Bookmark" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Already bookmarked" })).toBeDisabled();
    });
  });
});
