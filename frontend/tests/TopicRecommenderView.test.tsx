import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { TopicRecommenderView } from "../src/features/recommendations/TopicRecommenderView";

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

const SAMPLE_REC = {
  id: "rec-1",
  dedup_key: "ioc_infrastructure:domain:1",
  category: "ioc_infrastructure",
  title: "Enrich & Pivot 2 Unenriched IOC(s)",
  why_suggested: "2 organization IOC(s) lack M22 passive enrichment.",
  relevance_score: 79,
  severity: "high",
  source_reliability: "C",
  confidence: 65,
  epistemic_label: "hypothesis",
  data_freshness: "fresh",
  date_range_start: null,
  date_range_end: null,
  sectors: ["bfsi"],
  regions: ["india"],
  trigger_entities: [
    {
      entity_type: "ioc",
      entity_id: "ioc-1",
      label: "c2[.]sample[.]test",
      source_name: "Internal Feed",
      reference_url: "https://example.org/report",
      observed_at: null,
      defanged_value: "c2[.]sample[.]test",
    },
  ],
  suggested_questions: ["Do indicators share ASN infrastructure?"],
  recommended_pivots: ["Run M22 passive enrichment."],
  recommended_template_key: "ioc_infrastructure",
  limitations: "Missing enrichment is an evidence gap — never assume benign.",
  signal_breakdown: {
    source_reliability_score: 18,
    freshness_score: 20,
    evidence_gap_score: 18,
  },
  engine_version: "p4.1",
  generated_at: "2026-12-19T15:00:00Z",
  decision: null,
};

describe("P4 TopicRecommenderView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.location.hash = "";
  });

  it("renders cards, scoring breakdown, non-clickable defanged IOC, and Start Hunt / Draft Report actions", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/settings/me")) {
        return mockJsonResponse({ preferred_sectors: ["bfsi"], preferred_regions: ["india"] });
      }
      if (url.includes("/convert-to-hunt") && init?.method === "POST") {
        return mockJsonResponse({ recommendation: SAMPLE_REC, hunt_case_id: "h-1", case_code: "TNX-HUNT-2026-0001" });
      }
      if (url.includes("/recommendations")) {
        return mockJsonResponse({
          items: [SAMPLE_REC],
          facets: {
            total_active: 1,
            total_accepted: 0,
            total_dismissed: 0,
            total_bookmarked: 0,
            total_converted_to_hunt: 0,
            total_converted_to_report: 0,
          },
        });
      }
      return mockJsonResponse({});
    });

    render(<TopicRecommenderView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    await waitFor(() => {
      expect(screen.getByText("Enrich & Pivot 2 Unenriched IOC(s)")).toBeInTheDocument();
    });
    expect(screen.getByText("sector: bfsi")).toBeInTheDocument();
    expect(screen.getByText("region: india")).toBeInTheDocument();
    expect(screen.getByText("c2[.]sample[.]test")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /c2/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Source Ref/i })).not.toBeInTheDocument();
    expect(screen.getByText(/evidence_gap_score: 18/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Start Hunt" }));
    await waitFor(() => {
      expect(globalThis.location.hash).toBe("#/hunting-room");
    });
  });

  it("shows honest empty state and hides mutating controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/settings/me")) {
        return mockJsonResponse({ preferred_sectors: [], preferred_regions: [] });
      }
      return mockJsonResponse({
        items: [],
        facets: {
          total_active: 0,
          total_accepted: 0,
          total_dismissed: 0,
          total_bookmarked: 0,
          total_converted_to_hunt: 0,
          total_converted_to_report: 0,
        },
      });
    });

    render(<TopicRecommenderView currentUser={VIEWER_USER} csrfToken="csrf-1" />);

    await waitFor(() => {
      expect(screen.getByText("No matching topic recommendations")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Generate Recommendations" })).not.toBeInTheDocument();
  });
});
