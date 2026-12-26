import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../../auth/types";
import { HuntingRoomView } from "../HuntingRoomView";

const ANALYST_USER: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

function mockJson(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function setupHuntMocks(withNodes = true) {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
    const target = String(url);
    if (target.includes("/hunting/cases/case-1")) {
      return Promise.resolve(
        mockJson({
          id: "case-1",
          case_code: "HUNT-001",
          title: "Suspicious Beacon",
          status: "active",
          priority: "high",
          classification: "tlp_amber",
          tags: [],
          is_preserved: false,
          node_count: withNodes ? 1 : 0,
          edge_count: 0,
          evidence_count: 1,
          hypothesis: "Possible C2",
          detection_artifacts: [],
          nodes: withNodes
            ? [
                {
                  id: "n-1",
                  node_key: "ip:93.184.216.34",
                  node_type: "ip",
                  label: "93[.]184[.]216[.]34",
                  defanged_value: "93[.]184[.]216[.]34",
                  epistemic_label: "observed_fact",
                  confidence: 85,
                  source_name: "Feed Engine",
                  reference_url: null,
                  metadata: {},
                  collected_at: "2026-12-26T10:05:00Z",
                },
              ]
            : [],
          nodes_total: withNodes ? 1 : 0,
          truncated: false,
          edges: [],
          evidence: [],
          timeline_events: [
            {
              id: "ev-1",
              step_number: 1,
              event_type: "case_cloned",
              title: "Cloned from previous hunt",
              details: null,
              epistemic_label: "observed_fact",
              occurred_at: "2026-12-26T10:05:00Z",
            },
          ],
          recommended_next_steps: [],
        })
      );
    }
    return Promise.resolve(
      mockJson({
        items: [
          {
            id: "case-1",
            case_code: "HUNT-001",
            title: "Suspicious Beacon",
            status: "active",
            priority: "high",
            classification: "tlp_amber",
            tags: [],
            is_preserved: false,
            node_count: withNodes ? 1 : 0,
            edge_count: 0,
            evidence_count: 1,
          },
        ],
        counts: { total: 1, open: 0, active: 1, monitoring: 0, closed: 0, preserved: 0 },
      })
    );
  });
}

describe("M30–M35 HuntingRoomView analyst workbench", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders KPI strip, readable IST timestamps, enum labels, fullscreen graph, and drawers", async () => {
    setupHuntMocks(true);
    render(<HuntingRoomView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    await waitFor(() => {
      expect(screen.getByText("Relationship Graph (1 nodes)")).toBeInTheDocument();
    });

    // KPI strip + human-readable labels & IST timestamps (no raw ISO string)
    expect(screen.getByText("Total Hunts")).toBeInTheDocument();
    expect(screen.getByText("Preserved Holds")).toBeInTheDocument();
    expect(screen.getByText("Case Cloned")).toBeInTheDocument();
    expect(screen.getByText("26 Dec 2026 · 15:35 IST")).toBeInTheDocument();
    expect(screen.queryByText("2026-12-26T10:05:00Z")).not.toBeInTheDocument();

    // Fullscreen toggle + Escape to exit
    fireEvent.click(screen.getByRole("button", { name: "Fullscreen" }));
    expect(screen.getByRole("dialog", { name: "Fullscreen relationship graph" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Fullscreen relationship graph" })).not.toBeInTheDocument();

    // Node click opens right slide-over Node Inspector drawer
    fireEvent.click(screen.getByRole("button", { name: /ip: 93\[\.\]184\[\.\]216\[\.\]34/i }));
    const inspector = screen.getByRole("dialog", { name: "Node Inspector drawer" });
    expect(inspector).toBeInTheDocument();
    fireEvent.click(within(inspector).getByRole("button", { name: "+ Add Pivot" }));
    expect(screen.getByText("Add Manual Pivot (Offline)")).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Node Inspector drawer" })).not.toBeInTheDocument();

    // Bottom tabs switch cleanly
    fireEvent.click(screen.getByRole("tab", { name: "Replay" }));
    expect(screen.getByLabelText("Replay step scrubber")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    expect(screen.getByText("Cloned from previous hunt")).toBeInTheDocument();

    // Collapsible Cases drawer
    fireEvent.click(screen.getByRole("button", { name: "Open hunt cases drawer" }));
    expect(screen.getByRole("dialog", { name: "Hunt Cases drawer" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Hunt Cases drawer" })).not.toBeInTheDocument();
  });

  it("shows + Seed First Node empty-state CTA when 0 nodes exist", async () => {
    setupHuntMocks(false);
    render(<HuntingRoomView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "+ Seed First Node" })).toBeInTheDocument();
    });
  });
});
