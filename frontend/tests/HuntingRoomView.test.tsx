import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { HuntingRoomView } from "../src/features/hunting/HuntingRoomView";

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
  ...ANALYST_USER,
  id: "u-viewer",
  role: "viewer",
};

const SAMPLE_CASE = {
  id: "case-1",
  case_code: "TNX-HUNT-2026-0001",
  title: "C2 Infrastructure Investigation",
  status: "active",
  priority: "high",
  classification: "tlp_amber",
  tags: ["c2"],
  is_preserved: false,
  node_count: 2,
  edge_count: 1,
  evidence_count: 1,
};

const SAMPLE_DETAIL = {
  ...SAMPLE_CASE,
  hypothesis: "Possible shared beacon hosting.",
  detection_artifacts: [],
  nodes: [
    {
      id: "n-1",
      node_type: "ioc",
      node_key: "ioc:1",
      label: "beacon[.]bad[.]test",
      defanged_value: "beacon[.]bad[.]test",
      source_name: "Internal Feed",
      reference_url: null,
      metadata: {},
      confidence: 70,
      epistemic_label: "source_claim",
      collected_at: "2026-12-19T12:00:00Z",
    },
    {
      id: "n-2",
      node_type: "ip",
      node_key: "ip:198[.]51[.]100[.]9",
      label: "198[.]51[.]100[.]9",
      defanged_value: "198[.]51[.]100[.]9",
      source_name: "Manual Observation",
      reference_url: null,
      metadata: {},
      confidence: 40,
      epistemic_label: "hypothesis",
      collected_at: "2026-12-19T12:05:00Z",
    },
  ],
  nodes_total: 2,
  truncated: false,
  edges: [
    {
      id: "e-1",
      source_node_id: "n-1",
      target_node_id: "n-2",
      relation_type: "analyst_hypothesis",
      label: "possible host",
      is_hypothesis: true,
      source_name: "Manual Observation",
      reference_url: null,
      confidence: 40,
      epistemic_label: "hypothesis",
    },
  ],
  evidence: [
    {
      id: "ev-1",
      title: "Passive DNS Snapshot",
      collection_method: "manual_pivot",
      source_name: "Analyst",
      reference_url: null,
      defanged_indicator: "beacon[.]bad[.]test",
      summary: "Observed during triage.",
      observed_at: null,
      collected_at: "2026-12-19T12:06:00Z",
      confidence: 55,
      epistemic_label: "source_claim",
      is_preserved: true,
      retention_hold_reason: "Active case",
    },
  ],
  timeline_events: [
    {
      id: "t-1",
      step_number: 1,
      event_type: "case_created",
      title: "Case opened: TNX-HUNT-2026-0001",
      details: "Initial hypothesis logged.",
      epistemic_label: "observed_fact",
      occurred_at: "2026-12-19T12:00:00Z",
    },
    {
      id: "t-2",
      step_number: 2,
      event_type: "pivot_manual",
      title: "Manual pivot: 198[.]51[.]100[.]9",
      details: "Analyst hypothesis edge added.",
      epistemic_label: "hypothesis",
      occurred_at: "2026-12-19T12:05:00Z",
    },
  ],
  recommended_next_steps: [
    {
      action: "Verify dashed hypothesis edges with corroborating evidence.",
      epistemic_label: "hypothesis",
    },
  ],
};

function stubFetch() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("/hunting/cases/case-1/nodes") && init?.method === "POST") {
      return mockJsonResponse(SAMPLE_DETAIL.nodes[1], 201);
    }
    if (url.includes("/hunting/cases/case-1")) {
      return mockJsonResponse(SAMPLE_DETAIL);
    }
    if (url.includes("/hunting/cases")) {
      return mockJsonResponse({
        items: [SAMPLE_CASE],
        counts: { total: 1, open: 0, active: 1, monitoring: 0, closed: 0, preserved: 0 },
      });
    }
    return mockJsonResponse({}, 200);
  });
}

describe("P3 HuntingRoomView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.location.hash = "";
  });

  it("renders 4-panel workbench, dashed hypothesis edge, non-clickable defanged IOC, and replay scrubber", async () => {
    stubFetch();
    render(<HuntingRoomView currentUser={ANALYST_USER} csrfToken="csrf-123" />);

    await waitFor(() => {
      expect(screen.getByRole("option", { name: /TNX-HUNT-2026-0001/ })).toBeInTheDocument();
    });

    // Open Node Inspector drawer by clicking the IOC node in the graph
    fireEvent.click(await screen.findByRole("button", { name: /beacon/i }));
    expect(screen.getByLabelText("10-stage hunt workflow contract")).toBeInTheDocument();
    expect(screen.getByText(/1\. hypothesis framing/i)).toBeInTheDocument();

    // Inspector shows non-clickable defanged IOC (no anchor wrapping the indicator)
    await waitFor(() => {
      expect(screen.getByText("Defanged Indicator")).toBeInTheDocument();
    });
    expect(screen.getByText("Provenance Verified")).toBeInTheDocument();
    expect(screen.getByText("Defanged OK")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /beacon/i })).not.toBeInTheDocument();

    // Dashed hypothesis edge rendered in native SVG
    expect(document.querySelector('g[data-edge-hypothesis="true"]')).not.toBeNull();
    const dashedLine = document.querySelector('line[stroke-dasharray="6 4"]');
    expect(dashedLine).not.toBeNull();

    // Replay tab steps deterministically through persisted events
    fireEvent.click(screen.getByRole("tab", { name: "Replay" }));
    expect(screen.getByText("Step 2 / 2")).toBeInTheDocument();
    expect(screen.getByText("Manual pivot: 198[.]51[.]100[.]9")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Prev Step" }));
    expect(screen.getByText("Step 1 / 2")).toBeInTheDocument();
    expect(screen.getByText("Case opened: TNX-HUNT-2026-0001")).toBeInTheDocument();

    // Manual pivot form submits offline hypothesis node
    fireEvent.click(screen.getAllByRole("button", { name: "+ Add Pivot" })[0]);
    fireEvent.change(screen.getByPlaceholderText("Entity label / value"), {
      target: { value: "pivot2.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Hypothesis Node" }));
    await waitFor(() => {
      expect(screen.getByText(/Manual hypothesis node added offline/i)).toBeInTheDocument();
    });
  });

  it("hides mutating controls for viewer role", async () => {
    stubFetch();
    render(<HuntingRoomView currentUser={VIEWER_USER} csrfToken="csrf-123" />);

    await waitFor(() => {
      expect(screen.getByRole("option", { name: /TNX-HUNT-2026-0001/ })).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Open Hunt Case" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add Hypothesis Node" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Clone Hunt" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retention Dry-Run" })).not.toBeInTheDocument();
  });
});
