import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TriageQueuePanel } from "../src/features/assets/TriageQueuePanel";

function mockTriageFetch() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
    const t = String(url);
    const method = init?.method ?? "GET";
    if (t.includes("/assets/hits/summary")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            total: 1,
            new_count: 1,
            triaging_count: 0,
            escalated_count: 0,
            dismissed_count: 0,
            stale_count: 1,
            p1_india_count: 1,
            p2_neighbours_count: 0,
            p3_global_count: 0,
          }),
          { status: 200 }
        )
      );
    }
    if (t.includes("/promote-to-hunt") && method === "POST") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            hit_id: "h-1",
            hunt_case_id: "hc-1",
            case_code: "TNX-HUNT-2026-0001",
            created: true,
            reused: false,
            triage_status: "escalated",
          }),
          { status: 200 }
        )
      );
    }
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
            age_hours: 6.5,
            sla_target_hours: 4,
            is_stale: true,
            created_at: "2026-12-25T00:00:00Z",
          },
        ]),
        { status: 200 }
      )
    );
  });
}

describe("v1.3.2 TriageQueuePanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders KPI strip, SLA breached badge, and promotes hit to hunt", async () => {
    mockTriageFetch();
    render(<TriageQueuePanel canMutate={true} csrfToken="csrf-123" />);

    await waitFor(() => {
      expect(screen.getByText(/Unified Triage Queue \(1\)/i)).toBeTruthy();
      expect(screen.getByText("SLA breached")).toBeTruthy();
      expect(screen.getByText(/6\.5h \/ 4h SLA/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Promote to Hunt" }));
    await waitFor(() => {
      expect(screen.getByText(/Promoted to Hunt Case TNX-HUNT-2026-0001/i)).toBeTruthy();
    });
  });

  it("keeps viewer read-only without Promote to Hunt button", async () => {
    mockTriageFetch();
    render(<TriageQueuePanel canMutate={false} csrfToken={null} />);

    await waitFor(() => {
      expect(screen.getByText("SLA breached")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "Promote to Hunt" })).toBeNull();
  });
});
