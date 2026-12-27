import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { HandoversView } from "../src/features/handovers/HandoversView";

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

function mockHandoversFetch() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
    const t = String(url);
    if (t.includes("/handovers/carryover") && init?.method === "POST") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            id: "h-2",
            handover_code: "SITREP-002",
            shift_label: "Carryover from SITREP-001",
            summary: "Carried over.",
            carried_over_from_id: "h-1-12345678",
            geo_tier_summary: { P1_INDIA: 2, P2_NEIGHBOURS: 1, P3_GLOBAL: 0, stale_hit_count: 1 },
          }),
          { status: 201 }
        )
      );
    }
    return Promise.resolve(
      new Response(
        JSON.stringify([
          {
            id: "h-1-12345678",
            handover_code: "SITREP-001",
            shift_label: "Day Shift",
            summary: "Active monitoring.",
            signed_off_at: "2026-12-25T10:00:00Z",
            carried_over_from_id: "prev-00001111",
            geo_tier_summary: {
              P1_INDIA: 2,
              P2_NEIGHBOURS: 1,
              P3_GLOBAL: 3,
              stale_hit_count: 1,
              escalated_hit_count: 1,
            },
          },
        ]),
        { status: 200 }
      )
    );
  });
}

describe("v1.3.3 HandoverCarryoverV133", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders geo_tier_summary, carryover badge, immutability notice, and triggers carryover", async () => {
    mockHandoversFetch();
    render(<HandoversView currentUser={ANALYST} csrfToken="csrf-123" />);

    await waitFor(() => {
      expect(screen.getByText(/India Priority: 2/i)).toBeTruthy();
      expect(screen.getByText(/Carried over from previous shift/i)).toBeTruthy();
      expect(screen.getByText(/Signed off and immutable/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Carry Over from Last Shift" }));
    await waitFor(() => {
      expect(screen.getByText(/Carried over into draft SITREP-002/i)).toBeTruthy();
    });
  });

  it("keeps viewer read-only without Carry Over or Log Sitrep controls", async () => {
    mockHandoversFetch();
    render(<HandoversView currentUser={VIEWER} csrfToken={null} />);

    await waitFor(() => {
      expect(screen.getByText("SITREP-001")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "Carry Over from Last Shift" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Log Sitrep/i })).toBeNull();
  });
});
