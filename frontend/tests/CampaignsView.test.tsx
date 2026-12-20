import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { CampaignsView } from "../src/features/campaigns/CampaignsView";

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

const SAMPLE_CAMPAIGN = {
  id: "cmp-1",
  organization_id: "org-1",
  is_shared: false,
  name: "Operation Horizon",
  slug: "operation-horizon",
  aliases: ["OpH"],
  campaign_type: "espionage",
  status: "active",
  objective: "Long-term intelligence collection.",
  description: "Tracked intrusion series.",
  target_sectors: ["Energy"],
  target_regions: ["India"],
  cve_ids: ["CVE-2026-4321"],
  mitre_techniques: ["T1190"],
  first_observed_at: "2026-05-01T00:00:00Z",
  last_observed_at: "2026-06-01T00:00:00Z",
  confidence: 70,
  epistemic_label: "analyst_assessment",
  classification: "tlp_amber",
  link_count: 1,
  updated_at: "2026-12-19T11:00:00Z",
};

describe("M26 CampaignsView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<CampaignsView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to browse campaign profiles/i)).toBeInTheDocument();
  });

  it("displays kill-chain timeline, non-clickable IOC, safe link, and attaches link with CSRF", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/campaigns/cmp-1/links") && init?.method === "POST") {
        return mockJsonResponse(
          {
            id: "lnk-2",
            organization_id: "org-1",
            campaign_id: "cmp-1",
            link_type: "external_report",
            kill_chain_phase: "initial_access",
            source_name: "Advisory Note",
            source_reference_url: "https://report.example.org/cmp",
            summary: "Spear-phishing observed.",
            confidence: 60,
            epistemic_label: "source_claim",
            event_at: null,
            source_record_present: true,
            linked_label: null,
            linked_defanged_value: null,
            linked_ioc_type: null,
            linked_url: null,
            created_at: "2026-12-19T11:05:00Z",
          },
          201
        );
      }
      if (url.includes("/campaigns/cmp-1")) {
        return mockJsonResponse({
          ...SAMPLE_CAMPAIGN,
          links: [
            {
              id: "lnk-1",
              organization_id: "org-1",
              campaign_id: "cmp-1",
              link_type: "ioc_link",
              kill_chain_phase: "command_and_control",
              source_name: "SOC",
              source_reference_url: "https://report.example.org/c1",
              summary: "Observed C2 IP.",
              confidence: 70,
              epistemic_label: "source_claim",
              event_at: "2026-05-10T00:00:00Z",
              source_record_present: true,
              linked_label: "ipv4: 203[.]0[.]113[.]42",
              linked_defanged_value: "203[.]0[.]113[.]42",
              linked_ioc_type: "ipv4",
              linked_url: null,
              created_at: "2026-12-19T11:00:00Z",
            },
          ],
          by_link_type: { ioc_link: 1 },
          by_kill_chain_phase: { command_and_control: 1 },
          has_campaign_evidence: true,
          evidence_limitation_notice: null,
        });
      }
      return mockJsonResponse({
        items: [SAMPLE_CAMPAIGN],
        total: 1,
        limit: 50,
        offset: 0,
        facets: {
          by_campaign_type: { espionage: 1 },
          by_status: { active: 1 },
          by_region: { India: 1 },
          total_links: 1,
        },
      });
    });

    const { container } = render(<CampaignsView currentUser={ANALYST_USER} csrfToken="csrf-26" />);

    await waitFor(() => {
      expect(
        screen.getByText(/Chronological Kill-Chain Timeline & Linked Entities — Operation Horizon/i)
      ).toBeInTheDocument();
      expect(screen.getByText("203[.]0[.]113[.]42")).toBeInTheDocument();
    });

    const links = Array.from(container.querySelectorAll("a"));
    expect(links.length).toBe(1);
    expect(links[0].getAttribute("href")).toBe("https://report.example.org/c1");
    expect(links[0].getAttribute("rel")).toBe("noopener noreferrer");

    fireEvent.change(screen.getByLabelText("Source Name"), { target: { value: "Advisory Note" } });
    fireEvent.change(screen.getByLabelText("Summary"), {
      target: { value: "Spear-phishing observed." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Attach Campaign Link" }));

    await waitFor(() => {
      expect(screen.getByText(/Campaign timeline event linked cleanly/i)).toBeInTheDocument();
    });

    const postCall = fetchSpy.mock.calls.find(
      ([u, init]) => String(u).includes("/links") && init?.method === "POST"
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-26");
  });

  it("hides create & attach forms for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      mockJsonResponse({
        items: [],
        total: 0,
        limit: 50,
        offset: 0,
        facets: {
          by_campaign_type: {},
          by_status: {},
          by_region: {},
          total_links: 0,
        },
      })
    );

    render(<CampaignsView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByLabelText("Campaign summary counts")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Create Campaign Profile" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Attach Campaign Link" })).toBeNull();
  });
});
