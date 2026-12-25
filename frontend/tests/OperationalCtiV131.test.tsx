import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AssetsView } from "../src/features/assets/AssetsView";
import type { AuthUser } from "../src/features/auth/types";
import { RequirementsView } from "../src/features/requirements/RequirementsView";

const ANALYST: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

const VIEWER: AuthUser = { ...ANALYST, id: "u-2", role: "viewer" };

describe("v1.3.1 Operational CTI UI (M48 + M50)", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders RequirementsView geo_tier badge, linked indicator, and hides mutations for viewer", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      const t = String(url);
      if (t.includes("/requirements/summary")) {
        return Promise.resolve(
          new Response(JSON.stringify({ total: 1, open: 1, in_progress: 0, fulfilled: 0 }), {
            status: 200,
          })
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: [
              {
                id: "r-1",
                code: "PIR-001",
                title: "Track BFSI phishing",
                requirement_type: "pir",
                priority: "critical",
                status: "open",
                geo_tier: "P1_INDIA",
                linked_hunt_case_id: "hc-1",
              },
            ],
          }),
          { status: 200 }
        )
      );
    });

    const { rerender } = render(<RequirementsView currentUser={ANALYST} csrfToken="csrf-1" />);
    await waitFor(() => {
      expect(screen.getByText("P1_INDIA")).toBeTruthy();
      expect(screen.getByText("Hunt Linked")).toBeTruthy();
    });
    expect(screen.getByRole("button", { name: /Add PIR \/ RFI/i })).toBeTruthy();

    rerender(<RequirementsView currentUser={VIEWER} csrfToken={null} />);
    expect(screen.queryByRole("button", { name: /Add PIR \/ RFI/i })).toBeNull();
  });

  it("renders AssetsView geo_tier badge, Recent Watchlist Hits, and viewer read-only state", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      const t = String(url);
      if (t.endsWith("/assets/hits")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "h-1",
                asset_id: "a-1",
                source_type: "certin_advisory",
                source_id: "s-1",
                matched_term: "portal[.]example[.]gov[.]in",
                geo_tier: "P1_INDIA",
                triage_status: "new",
                created_at: "2026-12-25T00:00:00Z",
              },
            ]),
            { status: 200 }
          )
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify([
            {
              id: "a-1",
              asset_code: "AST-001",
              asset_type: "domain",
              value: "portal.example.gov.in",
              normalized_value: "portal.example.gov.in",
              criticality: "crown_jewel",
              geo_tier: "P1_INDIA",
            },
          ]),
          { status: 200 }
        )
      );
    });

    const { rerender } = render(<AssetsView currentUser={ANALYST} csrfToken="csrf-1" />);
    await waitFor(() => {
      expect(screen.getByText(/Recent Watchlist Hits \(1\)/i)).toBeTruthy();
      expect(screen.getByText("certin_advisory")).toBeTruthy();
    });
    expect(screen.getByRole("button", { name: /Watch/i })).toBeTruthy();

    rerender(<AssetsView currentUser={VIEWER} csrfToken={null} />);
    expect(screen.queryByRole("button", { name: /Watch/i })).toBeNull();
  });
});
