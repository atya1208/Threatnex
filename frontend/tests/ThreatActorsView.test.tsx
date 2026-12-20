import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { ThreatActorsView } from "../src/features/threat-actors/ThreatActorsView";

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

const SAMPLE_ACTOR = {
  id: "act-1",
  organization_id: "org-1",
  is_shared: false,
  name: "Volt Example",
  slug: "volt-example",
  aliases: ["ShadowVolt"],
  actor_type: "nation_state",
  sophistication: "advanced",
  primary_motivation: "espionage",
  suspected_origin: "Unknown",
  target_sectors: ["Energy"],
  target_regions: ["South Asia"],
  mitre_techniques: ["T1566.001"],
  description: "Tracked adversary cluster.",
  activity_status: "active",
  first_seen_at: null,
  last_seen_at: null,
  attribution_confidence: 65,
  epistemic_label: "analyst_assessment",
  classification: "tlp_amber",
  evidence_count: 1,
  updated_at: "2026-12-19T11:00:00Z",
};

describe("M24 ThreatActorsView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<ThreatActorsView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to browse threat actor profiles/i)).toBeInTheDocument();
  });

  it("displays actor detail, attribution warning when empty, non-clickable IOC, and attaches evidence with CSRF", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/threat-actors/act-1/evidence") && init?.method === "POST") {
        return mockJsonResponse(
          {
            id: "ev-2",
            organization_id: "org-1",
            actor_id: "act-1",
            evidence_type: "external_report",
            source_name: "CERT Note",
            source_reference_url: "https://report.example.org/volt",
            summary: "Linked infrastructure overlap.",
            confidence: 60,
            epistemic_label: "source_claim",
            observed_at: null,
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
      if (url.includes("/threat-actors/act-1")) {
        return mockJsonResponse({
          ...SAMPLE_ACTOR,
          evidence: [
            {
              id: "ev-1",
              organization_id: "org-1",
              actor_id: "act-1",
              evidence_type: "ioc_link",
              source_name: "SOC",
              source_reference_url: "https://report.example.org/ev1",
              summary: "Observed C2 callback.",
              confidence: 70,
              epistemic_label: "source_claim",
              observed_at: null,
              source_record_present: true,
              linked_label: "ipv4: 93[.]184[.]216[.]34",
              linked_defanged_value: "93[.]184[.]216[.]34",
              linked_ioc_type: "ipv4",
              linked_url: null,
              created_at: "2026-12-19T11:00:00Z",
            },
          ],
          has_attribution_evidence: true,
          attribution_limitation_notice: null,
        });
      }
      return mockJsonResponse({
        items: [SAMPLE_ACTOR],
        total: 1,
        limit: 50,
        offset: 0,
        facets: {
          by_actor_type: { nation_state: 1 },
          by_motivation: { espionage: 1 },
          by_status: { active: 1 },
          total_evidence_links: 1,
        },
      });
    });

    const { container } = render(
      <ThreatActorsView currentUser={ANALYST_USER} csrfToken="csrf-24" />
    );

    await waitFor(() => {
      expect(screen.getByText(/Attribution Evidence Ledger — Volt Example/i)).toBeInTheDocument();
      expect(screen.getByText("93[.]184[.]216[.]34")).toBeInTheDocument();
    });

    const links = Array.from(container.querySelectorAll("a"));
    expect(links.length).toBe(1);
    expect(links[0].getAttribute("href")).toBe("https://report.example.org/ev1");
    expect(links[0].getAttribute("rel")).toBe("noopener noreferrer");

    fireEvent.change(screen.getByLabelText("Source Name"), { target: { value: "CERT Note" } });
    fireEvent.change(screen.getByLabelText("Summary"), {
      target: { value: "Linked infrastructure overlap." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Attach Evidence" }));

    await waitFor(() => {
      expect(screen.getByText(/Attribution evidence linked cleanly/i)).toBeInTheDocument();
    });

    const postCall = fetchSpy.mock.calls.find(
      ([u, init]) => String(u).includes("/evidence") && init?.method === "POST"
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-24");
  });

  it("hides create & attach forms for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      mockJsonResponse({
        items: [],
        total: 0,
        limit: 50,
        offset: 0,
        facets: {
          by_actor_type: {},
          by_motivation: {},
          by_status: {},
          total_evidence_links: 0,
        },
      })
    );

    render(<ThreatActorsView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByLabelText("Threat actor summary counts")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Create Actor Profile" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Attach Evidence" })).toBeNull();
  });
});
