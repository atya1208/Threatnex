import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { SearchView } from "../src/features/search/SearchView";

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

describe("M15 SearchView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<SearchView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to search intelligence records/i)).toBeInTheDocument();
  });

  it("renders unified results with safe <mark> highlighting and saves presets with CSRF", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
      const target = String(url);
      if (init?.method === "POST" && target.includes("/search/saved")) {
        return Promise.resolve(
          mockJsonResponse(
            {
              id: "saved-1",
              organization_id: "org-1",
              owner_user_id: "u-analyst",
              name: "Ransomware Alerts",
              query_text: "ransomware",
              filters: {},
              created_at: "2026-12-19T07:10:00Z",
              updated_at: "2026-12-19T07:10:00Z",
            },
            201
          )
        );
      }
      if (target.includes("/search/saved")) {
        return Promise.resolve(mockJsonResponse({ items: [], total: 0 }));
      }
      if (target.includes("/sources")) {
        return Promise.resolve(mockJsonResponse({ items: [{ id: "s1", name: "CISA" }], total: 1 }));
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [
            {
              record_type: "certin_advisory",
              id: "adv-1",
              title: "CIVN-2026-0010: Ransomware Alert",
              summary: "Details about ransomware vector.",
              source_name: "CERT-In",
              original_url: "https://www.cert-in.org.in/10",
              region: "india",
              category: "cert_advisory",
              threat_type: "ransomware",
              severity: "critical",
              cve_ids: ["CVE-2026-9001"],
              published_at: null,
              collected_at: "2026-12-19T07:10:00Z",
              epistemic_label: "source_claim",
              relevance_score: 3.0,
              matched_terms: ["ransomware"],
            },
          ],
          total: 1,
          limit: 25,
          offset: 0,
          query_text: "ransomware",
          sort: "relevance",
          engine: "postgresql_fts",
          facets: {
            by_record_type: { certin_advisory: 1 },
            by_region: { india: 1 },
            by_category: { cert_advisory: 1 },
            by_threat_type: { ransomware: 1 },
            by_severity: { critical: 1 },
          },
        })
      );
    });

    const { container } = render(<SearchView currentUser={ANALYST_USER} csrfToken="csrf-srch-1" />);

    await waitFor(() => {
      expect(screen.getByText("CVE-2026-9001")).toBeInTheDocument();
    });
    expect(container.querySelectorAll("mark").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Published: Not provided/i)).toBeInTheDocument();
    expect(screen.getByText("source_claim")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Preset Name"), {
      target: { value: "Ransomware Alerts" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Current Search" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Saved search preset created.");
    });

    const postCall = fetchMock.mock.calls.find(
      (call) => call[1]?.method === "POST" && String(call[0]).includes("/search/saved")
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-srch-1");
  });

  it("hides saved-search creation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      if (String(url).includes("/search/saved")) {
        return Promise.resolve(mockJsonResponse({ items: [], total: 0 }));
      }
      if (String(url).includes("/sources")) {
        return Promise.resolve(mockJsonResponse({ items: [], total: 0 }));
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [],
          total: 0,
          limit: 25,
          offset: 0,
          query_text: null,
          sort: "relevance",
          engine: "parameterized_fallback",
          facets: {
            by_record_type: {},
            by_region: {},
            by_category: {},
            by_threat_type: {},
            by_severity: {},
          },
        })
      );
    });

    render(<SearchView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/No saved searches yet/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Save Current Search" })).not.toBeInTheDocument();
  });
});
