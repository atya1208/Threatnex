import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { RiskAssessmentView } from "../src/features/risk-assessment/RiskAssessmentView";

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
  email: "viewer@threatnex.local",
  role: "viewer",
};

describe("M23 RiskAssessmentView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.location.hash = "";
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<RiskAssessmentView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to evaluate IOC reputation and explainable risk/i)
    ).toBeInTheDocument();
  });

  it("evaluates risk with CSRF, displays Unknown score honestly, signals, and safe reference link only", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/risk-assessment/summary")) {
        return mockJsonResponse({
          total_iocs: 1,
          assessed_iocs: 1,
          unassessed_iocs: 0,
          by_risk_band: { critical: 0, high: 0, medium: 0, low: 0, unknown: 1 },
          by_data_completeness: { complete: 0, partial: 0, insufficient: 1 },
        });
      }
      if (url.includes("/iocs?limit=100")) {
        return mockJsonResponse({
          items: [
            {
              id: "ioc-1",
              ioc_type: "domain",
              defanged_value: "c2[.]example[.]org",
            },
          ],
          total: 1,
        });
      }
      if (url.endsWith("/risk-assessment/iocs/ioc-1/evaluate") && init?.method === "POST") {
        return mockJsonResponse({
          id: "a-2",
          ioc_id: "ioc-1",
          assessment_version: "m23.1",
          risk_band: "unknown",
          risk_score: null,
          confidence: 10,
          data_completeness: "insufficient",
          epistemic_label: "hypothesis",
          signals: [],
          limitations: ["Missing or unavailable evidence does NOT prove the indicator is benign."],
          missing_evidence_count: 1,
          explanation_summary: "Insufficient directional evidence.",
          assessed_at: "2026-12-19T11:00:00Z",
        });
      }
      return mockJsonResponse({
        ioc_id: "ioc-1",
        ioc_type: "domain",
        defanged_value: "c2[.]example[.]org",
        latest_assessment: {
          id: "a-1",
          ioc_id: "ioc-1",
          assessment_version: "m23.1",
          risk_band: "unknown",
          risk_score: null,
          confidence: 10,
          data_completeness: "insufficient",
          epistemic_label: "hypothesis",
          signals: [
            {
              code: "m21_non_routable_ip",
              label: "Non-routable scope",
              direction: "context",
              weight: 0,
              evidence: "Observed RFC1918 context",
              source: "M21 classification",
              epistemic_label: "observed_fact",
            },
          ],
          limitations: ["No enrichment records exist."],
          missing_evidence_count: 1,
          explanation_summary: "Insufficient evidence to score.",
          assessed_at: "2026-12-19T10:00:00Z",
        },
        assessment_history: [],
        reputation_results: [
          {
            id: "rep-1",
            ioc_id: "ioc-1",
            provider: "manual_provider_report",
            verdict: "unknown",
            provider_score: null,
            confidence: 50,
            source_reference_url: "https://advisory.example.org/ref",
            evidence_summary: "Awaiting upstream confirmation.",
            limitations: null,
            epistemic_label: "source_claim",
            checked_at: "2026-12-19T10:00:00Z",
            expires_at: null,
            is_stale: false,
          },
        ],
        data_limitations_notice:
          "Missing or unavailable evidence is unknown and does NOT prove the indicator is benign.",
      });
    });

    const { container } = render(
      <RiskAssessmentView currentUser={ANALYST_USER} csrfToken="csrf-23" />
    );

    await waitFor(() => {
      expect(screen.getByText("Unknown — Insufficient Evidence")).toBeInTheDocument();
      expect(screen.getByLabelText("Data Limitations & Missing Evidence")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Evaluate Explainable Risk" }));

    await waitFor(() => {
      expect(screen.getByText(/Evaluated risk band 'unknown'/i)).toBeInTheDocument();
    });

    const evalCall = fetchSpy.mock.calls.find(
      ([u, init]) =>
        String(u).endsWith("/risk-assessment/iocs/ioc-1/evaluate") && init?.method === "POST"
    );
    expect(evalCall).toBeTruthy();
    const headers = evalCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-23");

    const links = Array.from(container.querySelectorAll("a"));
    expect(links.length).toBe(1);
    expect(links[0].getAttribute("href")).toBe("https://advisory.example.org/ref");
    expect(links[0].getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("hides evaluate button and reputation form for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/risk-assessment/summary")) {
        return mockJsonResponse({
          total_iocs: 0,
          assessed_iocs: 0,
          unassessed_iocs: 0,
          by_risk_band: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
          by_data_completeness: { complete: 0, partial: 0, insufficient: 0 },
        });
      }
      return mockJsonResponse({ items: [], total: 0 });
    });

    render(<RiskAssessmentView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByLabelText("Organization risk distribution")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Evaluate Explainable Risk" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save Reputation Result" })).toBeNull();
  });
});
