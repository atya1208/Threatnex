import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { CorrelationView } from "../src/features/correlation/CorrelationView";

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
  id: "u-viewer",
  email: "viewer@threatnex.local",
  display_name: "Viewer",
  organization_id: "org-1",
  role: "viewer",
  is_active: true,
  last_login_at: null,
};

const SAMPLE_LINKS_RESPONSE = {
  items: [
    {
      id: "corr-1",
      organization_id: "org-1",
      scope: "org",
      left_item: {
        id: "item-a",
        organization_id: "org-1",
        scope: "org",
        source_name_snapshot: "Source Alpha",
        canonical_url: "https://alpha.example.org/report-1",
        title: "Alpha Ransomware Alert",
        published_at: null,
        collected_at: "2026-12-19T10:00:00Z",
        epistemic_label: "source_claim",
      },
      right_item: {
        id: "item-b",
        organization_id: null,
        scope: "shared",
        source_name_snapshot: "Source Beta",
        canonical_url: "https://beta.example.org/report-2",
        title: "Beta Campaign Writeup",
        published_at: "2026-12-19T09:00:00Z",
        collected_at: "2026-12-19T10:05:00Z",
        epistemic_label: "source_claim",
      },
      relation_type: "shared_ioc",
      similarity_score: 0.75,
      match_reasons: {
        fingerprint_match: false,
        content_hash_match: false,
        title_jaccard: 0.25,
        shared_cves: ["CVE-2026-3333"],
        shared_mitre: ["T1059.001"],
        shared_iocs: {
          ipv4: ["198.51.100.12"],
          domains: ["evil.example.org"],
          urls: ["https://evil.example.org/stage"],
          hashes: [],
          emails: [],
        },
      },
      review_status: "auto_detected",
      epistemic_label: "hypothesis",
      detector_version: "m17.1",
      reviewed_by_user_id: null,
      reviewed_at: null,
      created_at: "2026-12-19T10:10:00Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  summary_counts: {
    total: 1,
    duplicates: 0,
    shared_ioc_cve: 1,
    shared_mitre: 0,
    confirmed: 0,
    dismissed: 0,
  },
};

const SAMPLE_RUNS_RESPONSE = {
  items: [
    {
      id: "run-1",
      organization_id: "org-1",
      triggered_by_user_id: "u-analyst",
      scope: "org",
      status: "ok",
      items_compared: 12,
      links_created: 1,
      links_updated: 0,
      exact_duplicates_found: 0,
      duration_ms: 8,
      error_message: null,
      started_at: "2026-12-19T10:10:00Z",
      finished_at: "2026-12-19T10:10:00Z",
    },
  ],
  total: 1,
  limit: 25,
  offset: 0,
};

describe("M17 CorrelationView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<CorrelationView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to inspect deduplication and correlation links/i)
    ).toBeInTheDocument();
  });

  it("renders side-by-side provenance, defangs shared IOCs, and sends CSRF on review", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes("/correlations/corr-1/review") && init?.method === "PATCH") {
        return Promise.resolve(
          mockJsonResponse({
            ...SAMPLE_LINKS_RESPONSE.items[0],
            review_status: "confirmed",
            epistemic_label: "analyst_assessment",
          })
        );
      }
      if (url.includes("/correlations/runs")) {
        return Promise.resolve(mockJsonResponse(SAMPLE_RUNS_RESPONSE));
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_LINKS_RESPONSE));
    });

    const { container } = render(
      <CorrelationView currentUser={ANALYST_USER} csrfToken="csrf-m17" />
    );

    await waitFor(() => {
      expect(screen.getByText("Alpha Ransomware Alert")).toBeInTheDocument();
    });

    expect(screen.getByText("Beta Campaign Writeup")).toBeInTheDocument();
    expect(screen.getByText("75% match")).toBeInTheDocument();
    expect(screen.getByText("Shared IPv4: 198[.]51[.]100[.]12")).toBeInTheDocument();
    expect(screen.getByText("Shared Domain: evil[.]example[.]org")).toBeInTheDocument();
    expect(screen.getByText("Shared URL: hxxps://evil[.]example[.]org/stage")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-3333")).toBeInTheDocument();
    expect(screen.getByText("T1059.001")).toBeInTheDocument();

    // Only the 2 provenance links are <a> tags — shared IOCs are strictly plain text
    const anchors = Array.from(container.querySelectorAll("a"));
    expect(anchors).toHaveLength(2);
    for (const a of anchors) {
      expect(a).toHaveAttribute("rel", "noopener noreferrer");
    }

    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => {
      const patchCall = fetchSpy.mock.calls.find(([u, i]) =>
        String(u).includes("/correlations/corr-1/review") && i?.method === "PATCH"
      );
      expect(patchCall).toBeDefined();
      const headers = (patchCall?.[1]?.headers ?? {}) as Record<string, string>;
      expect(headers["X-CSRF-Token"]).toBe("csrf-m17");
    });
  });

  it("hides run and review controls for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/correlations/runs")) {
        return Promise.resolve(mockJsonResponse(SAMPLE_RUNS_RESPONSE));
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_LINKS_RESPONSE));
    });

    render(<CorrelationView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText("Alpha Ransomware Alert")).toBeInTheDocument();
    });

    expect(
      screen.queryByRole("button", { name: /Run Deduplication/i })
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
  });
});
