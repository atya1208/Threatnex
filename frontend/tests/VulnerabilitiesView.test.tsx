import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { VulnerabilitiesView } from "../src/features/vulnerabilities/VulnerabilitiesView";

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

const SAMPLE_LIST = {
  items: [
    {
      id: "v-1",
      organization_id: "org-1",
      is_shared: false,
      cve_id: "CVE-2026-5001",
      title: "Unscored advisory flaw",
      description: "Test description",
      severity: "high",
      cvss_score: null,
      cvss_vector: null,
      cwe_ids: ["CWE-79"],
      affected_vendors: ["acme"],
      affected_products: ["gateway"],
      exploitation_status: "known_exploited",
      is_kev: true,
      kev_due_date: null,
      remediation_status: "unpatched",
      remediation_notes: null,
      source_name: "CERT-In",
      source_reference_url: "https://example.org/advisory",
      published_at: null,
      last_modified_at: null,
      confidence: 65,
      epistemic_label: "source_claim",
      classification: "tlp_green",
      link_count: 1,
      created_at: "2026-12-19T10:00:00Z",
      updated_at: "2026-12-19T10:00:00Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  facets: {
    by_severity: { high: 1 },
    by_exploitation_status: { known_exploited: 1 },
    by_remediation_status: { unpatched: 1 },
    kev_count: 1,
    total_links: 1,
  },
};

const SAMPLE_DETAIL = {
  ...SAMPLE_LIST.items[0],
  links: [
    {
      id: "lnk-1",
      organization_id: "org-1",
      vulnerability_id: "v-1",
      link_type: "ioc_link",
      certin_advisory_id: null,
      intelligence_item_id: null,
      campaign_id: null,
      threat_actor_id: null,
      malware_id: null,
      ioc_id: "ioc-1",
      source_name: "Sensor",
      source_reference_url: "https://example.org/ioc-ref",
      summary: "Observed exploitation source",
      confidence: 70,
      epistemic_label: "source_claim",
      observed_at: null,
      source_record_present: true,
      linked_label: "ipv4: 198[.]51[.]100[.]99",
      linked_defanged_value: "198[.]51[.]100[.]99",
      linked_ioc_type: "ipv4",
      linked_url: null,
      created_at: "2026-12-19T10:05:00Z",
    },
  ],
  has_evidence_links: true,
  limitations: [
    "CVSS score is not provided; severity should not be assumed from missing data.",
    "Publication date is not provided (never fabricated).",
  ],
};

describe("M27 VulnerabilitiesView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<VulnerabilitiesView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to browse and manage vulnerability intelligence/i)
    ).toBeInTheDocument();
  });

  it("renders honest Not scored/Not provided states, non-clickable defanged IOC, safe ref link, and sync with CSRF", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      const u = String(url);
      if (u.endsWith("/vulnerabilities/sync-from-sources") && init?.method === "POST") {
        return mockJsonResponse({
          cves_discovered: 2,
          vulnerabilities_created: 1,
          vulnerabilities_existing: 1,
          links_created: 2,
          links_skipped: 0,
          is_shared: false,
        });
      }
      if (u.endsWith("/vulnerabilities/v-1")) {
        return mockJsonResponse(SAMPLE_DETAIL);
      }
      return mockJsonResponse(SAMPLE_LIST);
    });

    render(<VulnerabilitiesView currentUser={ANALYST_USER} csrfToken="csrf-m27" />);

    await waitFor(() => {
      expect(screen.getAllByText("Unscored advisory flaw").length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText("Not scored")).toBeInTheDocument();
      expect(screen.getByText("Not provided")).toBeInTheDocument();
    });
    expect(screen.getByText(/CVSS:\s*Not scored/i)).toBeInTheDocument();
    const cvssDd = screen.getByText("CVSS Score").nextElementSibling;
    expect(cvssDd).toHaveTextContent("Not scored");
    const pubDd = screen.getByText("Published").nextElementSibling;
    expect(pubDd).toHaveTextContent("Not provided");

    const defangedEl = screen.getByText("198[.]51[.]100[.]99");
    expect(defangedEl.tagName.toLowerCase()).not.toBe("a");

    const refLink = screen.getByRole("link", { name: "Reference" });
    expect(refLink).toHaveAttribute("rel", "noopener noreferrer");

    fireEvent.click(screen.getByRole("button", { name: /Sync CVEs from Ingested Sources/i }));
    await waitFor(() => {
      expect(screen.getByText(/Offline sync complete: discovered 2 CVEs/i)).toBeInTheDocument();
    });

    const syncCall = fetchSpy.mock.calls.find(([u]) =>
      String(u).endsWith("/vulnerabilities/sync-from-sources")
    );
    expect(syncCall).toBeTruthy();
    const headers = syncCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-m27");
  });

  it("hides mutating controls for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
      if (String(url).endsWith("/vulnerabilities/v-1")) {
        return mockJsonResponse(SAMPLE_DETAIL);
      }
      return mockJsonResponse(SAMPLE_LIST);
    });

    render(<VulnerabilitiesView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText("Unscored advisory flaw")).toBeInTheDocument();
    });
    expect(
      screen.queryByRole("button", { name: /Sync CVEs from Ingested Sources/i })
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/Create CVE Record/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Attach Link" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Enrich EPSS / KEV" })).not.toBeInTheDocument();
  });

  it("displays honest EPSS Not fetched state when unscored", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/vulnerabilities/v-1")) {
        return mockJsonResponse(SAMPLE_DETAIL);
      }
      return mockJsonResponse(SAMPLE_LIST);
    });
    render(<VulnerabilitiesView currentUser={VIEWER_USER} csrfToken="csrf-v" />);
    await waitFor(() => {
      expect(screen.getByText("EPSS Score")).toBeInTheDocument();
    });
    expect(screen.getByText("Not fetched")).toBeInTheDocument();
  });
});
