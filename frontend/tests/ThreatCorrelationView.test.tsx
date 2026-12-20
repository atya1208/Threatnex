import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThreatCorrelationView } from "../src/features/threat-correlation/ThreatCorrelationView";

const analystUser = {
  id: "u-analyst",
  organization_id: "org-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  role: "analyst" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-19T00:00:00Z",
};

const viewerUser = { ...analystUser, id: "u-viewer", role: "viewer" as const };

const sampleList = {
  items: [
    {
      id: "corr-1",
      organization_id: "org-1",
      is_shared: false,
      left_entity_type: "ioc",
      right_entity_type: "threat_actor",
      left_entity_key: "ioc:11111111-1111-1111-1111-111111111111",
      right_entity_key: "threat_actor:22222222-2222-2222-2222-222222222222",
      left_entity_id: "11111111-1111-1111-1111-111111111111",
      right_entity_id: "22222222-2222-2222-2222-222222222222",
      left_label_snapshot: "198[.]51[.]100[.]10",
      right_label_snapshot: "APT-Test",
      relation_type: "shared_ioc",
      correlation_score: 0.75,
      match_reasons: {
        shared_iocs_defanged: ["198[.]51[.]100[.]10"],
        limitations: "Derived overlap does not prove attribution.",
      },
      provenance_refs: [
        {
          source_table: "threat_actor_evidence",
          source_name: "CERT-In Note",
          reference_url: "https://www.cert-in.org.in/",
        },
      ],
      review_status: "auto_detected",
      epistemic_label: "hypothesis",
      detector_version: "m29.1",
      reviewed_by_user_id: null,
      reviewed_at: null,
      created_at: "2026-12-19T12:00:00Z",
      updated_at: "2026-12-19T12:00:00Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  facets: {
    by_relation_type: { shared_ioc: 1 },
    by_review_status: { auto_detected: 1 },
    total_direct: 0,
    total_derived: 1,
  },
};

const sampleNeighborhood = {
  root_entity_key: "ioc:11111111-1111-1111-1111-111111111111",
  depth: 1,
  max_nodes: 50,
  min_score: 0,
  truncated: false,
  nodes: [
    {
      entity_key: "ioc:11111111-1111-1111-1111-111111111111",
      entity_type: "ioc",
      entity_id: "11111111-1111-1111-1111-111111111111",
      label: "198[.]51[.]100[.]10",
      depth: 0,
      is_root: true,
    },
    {
      entity_key: "threat_actor:22222222-2222-2222-2222-222222222222",
      entity_type: "threat_actor",
      entity_id: "22222222-2222-2222-2222-222222222222",
      label: "APT-Test",
      depth: 1,
      is_root: false,
    },
    {
      entity_key: "malware:33333333-3333-3333-3333-333333333333",
      entity_type: "malware",
      entity_id: "33333333-3333-3333-3333-333333333333",
      label: "WiperX",
      depth: 1,
      is_root: false,
    },
  ],
  edges: [
    {
      id: "e-hyp",
      source_key: "ioc:11111111-1111-1111-1111-111111111111",
      target_key: "threat_actor:22222222-2222-2222-2222-222222222222",
      relation_type: "shared_ioc",
      correlation_score: 0.75,
      review_status: "auto_detected",
      epistemic_label: "hypothesis",
      is_hypothesis: true,
      is_shared: false,
    },
    {
      id: "e-dir",
      source_key: "threat_actor:22222222-2222-2222-2222-222222222222",
      target_key: "malware:33333333-3333-3333-3333-333333333333",
      relation_type: "direct_evidence",
      correlation_score: 0.92,
      review_status: "confirmed",
      epistemic_label: "source_claim",
      is_hypothesis: false,
      is_shared: true,
    },
  ],
};

describe("ThreatCorrelationView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders hypothesis banner, non-clickable defanged IOC, SVG edges, and escalate action", async () => {
    const onNavigateHunting = vi.fn();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/escalate-to-hunt") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            hunt_case_id: "hc-1",
            case_code: "TNX-HUNT-2026-0001",
            correlation_id: "corr-1",
          }),
          { status: 200 }
        );
      }
      if (url.includes("/neighborhood")) {
        return new Response(JSON.stringify(sampleNeighborhood), { status: 200 });
      }
      if (url.includes("/runs")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response(JSON.stringify(sampleList), { status: 200 });
    });

    render(
      <ThreatCorrelationView
        currentUser={analystUser}
        csrfToken="csrf-1"
        onNavigateHunting={onNavigateHunting}
      />
    );

    expect(await screen.findByText(/Analytical Hypothesis Notice/i)).toBeInTheDocument();
    const iocMatches = await screen.findAllByText("198[.]51[.]100[.]10");
    expect(iocMatches.length).toBeGreaterThanOrEqual(1);
    for (const el of iocMatches) {
      expect(el.closest("a")).toBeNull();
    }

    fireEvent.click(screen.getByRole("button", { name: "Escalate to Hunt" }));
    await waitFor(() => expect(onNavigateHunting).toHaveBeenCalledTimes(1));
    expect(
      fetchMock.mock.calls.some(([u]) => String(u).includes("/corr-1/escalate-to-hunt"))
    ).toBe(true);

    // Switch to SVG Neighborhood Explorer and assert dashed hypothesis vs solid direct edges
    fireEvent.click(screen.getByRole("tab", { name: /Neighborhood Explorer/i }));
    await waitFor(() => {
      const hypEdge = document.querySelector('g[data-edge-hypothesis="true"] line');
      const dirEdge = document.querySelector('g[data-edge-hypothesis="false"] line');
      expect(hypEdge).toHaveAttribute("stroke-dasharray", "6 4");
      expect(dirEdge).not.toHaveAttribute("stroke-dasharray");
    });
  });

  it("hides mutation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input).includes("/runs")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response(JSON.stringify(sampleList), { status: 200 });
    });

    render(<ThreatCorrelationView currentUser={viewerUser} csrfToken={null} />);
    await screen.findByText("APT-Test");
    expect(screen.queryByRole("button", { name: /Run Cross-Entity Correlation/i })).toBeNull();
    expect(screen.queryByRole("button", { name: "Manual Entity Link" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Confirm" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Escalate to Hunt" })).toBeNull();
  });
});
