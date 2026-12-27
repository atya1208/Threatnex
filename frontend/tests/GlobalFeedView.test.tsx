import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { GlobalFeedView } from "../src/features/global-feed/GlobalFeedView";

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

const SAMPLE_ITEM = {
  id: "g-1",
  organization_id: null,
  scope: "shared" as const,
  source_id: "src-1",
  source_name_snapshot: "BleepingComputer",
  reliability_tier: "B_usually_reliable",
  external_id: "bc-1",
  canonical_url: "https://www.bleepingcomputer.com/news/1",
  title: "Ransomware Gang Exploits Zero-Day",
  summary: "Details of CVE-2026-4444 exploitation.",
  raw_categories: ["ransomware"],
  region: "global",
  category: "news" as const,
  threat_type: "ransomware" as const,
  severity_hint: "critical" as const,
  cve_ids: ["CVE-2026-4444"],
  triage_status: "new" as const,
  published_at: null,
  collected_at: "2026-12-19T07:02:00Z",
  content_hash: "a".repeat(64),
  epistemic_label: "source_claim",
};

describe("M14 GlobalFeedView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<GlobalFeedView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to inspect international intelligence feeds/i)
    ).toBeInTheDocument();
  });

  it("renders freshness strip, safe links, badges, CVEs, and triggers CSRF triage", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "PATCH") {
        return Promise.resolve(mockJsonResponse({ ...SAMPLE_ITEM, triage_status: "reviewed" }));
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [SAMPLE_ITEM],
          total: 1,
          limit: 50,
          offset: 0,
          facets: { categories: { news: 1 }, threat_types: { ransomware: 1 }, severities: { critical: 1 }, regions: { global: 1 } },
          freshness: { healthy: 2, stale: 1, failing: 0, rate_limited: 1, never_fetched: 3 },
        })
      );
    });

    render(<GlobalFeedView currentUser={ADMIN_USER} csrfToken="csrf-gf-1" />);

    await waitFor(() => {
      expect(screen.getByText("Ransomware Gang Exploits Zero-Day")).toBeInTheDocument();
    });
    const link = screen.getByRole("link", { name: "Ransomware Gang Exploits Zero-Day" });
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("CVE-2026-4444")).toBeInTheDocument();
    expect(screen.getByText("BleepingComputer (Tier B)")).toBeInTheDocument();
    expect(screen.getByText("Stale")).toBeInTheDocument();

    // Switch to Table view to verify epistemic badge & formatted published label
    fireEvent.click(screen.getByRole("button", { name: "Table" }));
    expect(screen.getByText("source_claim")).toBeInTheDocument();
    expect(screen.getByText(/Published:/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Triage status for Ransomware Gang Exploits Zero-Day"), {
      target: { value: "reviewed" },
    });

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Updated triage to reviewed.");
    });

    const patchCall = fetchMock.mock.calls.find((call) => call[1]?.method === "PATCH");
    expect(patchCall).toBeTruthy();
    const headers = patchCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-gf-1");
  });

  it("hides mutation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        items: [SAMPLE_ITEM],
        total: 1,
        limit: 50,
        offset: 0,
        facets: { categories: {}, threat_types: {}, severities: {}, regions: {} },
        freshness: { healthy: 0, stale: 0, failing: 0, rate_limited: 0, never_fetched: 0 },
      })
    );

    render(<GlobalFeedView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Read-only viewer access/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Fetch Global Feeds" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Re-classify Items" })).not.toBeInTheDocument();
  });
});
