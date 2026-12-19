import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { EnrichmentView } from "../src/features/enrichment/EnrichmentView";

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

const PROVIDERS = [
  {
    id: "reverse_dns",
    display_name: "Reverse DNS PTR (DoH)",
    supported_ioc_types: ["ipv4", "ipv6"],
    opsec_mode: "Passive PTR",
    ttl_hours: 24,
    zero_key: true,
    endpoint_hint: "https://dns.google/resolve",
    limitations: "Missing PTR does not imply benignity.",
  },
  {
    id: "asn_geo_cymru",
    display_name: "Team Cymru BGP/ASN (DoH TXT)",
    supported_ioc_types: ["ipv4", "ipv6"],
    opsec_mode: "Passive BGP TXT",
    ttl_hours: 24,
    zero_key: true,
    endpoint_hint: "origin.asn.cymru.com",
    limitations: "Country-level only.",
  },
];

describe("M22 EnrichmentView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.location.hash = "";
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<EnrichmentView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to run passive IOC enrichment/i)).toBeInTheDocument();
  });

  it("runs enrichment with CSRF header, shows Data Integrity Notice, and renders non-clickable indicators", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/enrichment/providers")) {
        return mockJsonResponse({ providers: PROVIDERS });
      }
      if (url.includes("/iocs?limit=100")) {
        return mockJsonResponse({
          items: [
            {
              id: "ioc-1",
              ioc_type: "ipv4",
              defanged_value: "10[.]0[.]0[.]5",
              network_scope: "private",
            },
          ],
          total: 1,
        });
      }
      if (url.includes("/enrichment/runs")) {
        return mockJsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
      }
      if (url.endsWith("/enrichment/iocs/ioc-1") && init?.method === "POST") {
        return mockJsonResponse({
          ioc_id: "ioc-1",
          ioc_type: "ipv4",
          defanged_value: "10[.]0[.]0[.]5",
          run: {
            id: "run-1",
            ioc_id: "ioc-1",
            ioc_type: "ipv4",
            ioc_defanged_value: "10[.]0[.]0[.]5",
            providers_requested: ["reverse_dns"],
            status: "unavailable",
            succeeded_count: 0,
            no_data_count: 0,
            unsupported_count: 1,
            failed_count: 0,
            duration_ms: 1,
            started_at: "2026-12-19T10:00:00Z",
            finished_at: "2026-12-19T10:00:00Z",
          },
          results: [],
          has_unavailable_data: true,
          data_integrity_notice:
            "Unavailable or missing enrichment data is unknown and must never be treated as proof that an indicator is benign.",
        });
      }
      return mockJsonResponse({
        ioc_id: "ioc-1",
        ioc_type: "ipv4",
        defanged_value: "10[.]0[.]0[.]5",
        latest_by_provider: [
          {
            id: "rec-1",
            ioc_id: "ioc-1",
            provider: "reverse_dns",
            lookup_target: "10.0.0.5",
            status: "unsupported",
            summary: "Enrichment skipped for non-routable internal IP address.",
            normalized_data: { hostnames: ["internal.local"] },
            limitations: "Non-routable internal IP is never sent to external enrichment providers.",
            epistemic_label: "source_claim",
            http_status: null,
            duration_ms: 0,
            queried_at: "2026-12-19T10:00:00Z",
            expires_at: null,
            is_stale: true,
            served_from_cache: false,
          },
        ],
        history: [],
        has_unavailable_data: true,
        data_integrity_notice:
          "Unavailable or missing enrichment data is unknown and must never be treated as proof that an indicator is benign.",
      });
    });

    const { container } = render(<EnrichmentView currentUser={ANALYST_USER} csrfToken="csrf-22" />);

    await waitFor(() => {
      expect(screen.getByText(/Reverse DNS PTR/i)).toBeInTheDocument();
      expect(screen.getByLabelText("Data Integrity Notice")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Run Enrichment" }));

    await waitFor(() => {
      expect(screen.getByText(/Enrichment run finished/i)).toBeInTheDocument();
    });

    const postCall = fetchSpy.mock.calls.find(
      ([u, init]) => String(u).endsWith("/enrichment/iocs/ioc-1") && init?.method === "POST"
    );
    expect(postCall).toBeTruthy();
    const headers = postCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-22");
    expect(container.querySelectorAll("a").length).toBe(0);
  });

  it("hides Run Enrichment button for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/enrichment/providers")) {
        return mockJsonResponse({ providers: PROVIDERS });
      }
      if (url.includes("/iocs?limit=100")) {
        return mockJsonResponse({ items: [], total: 0 });
      }
      return mockJsonResponse({ items: [], total: 0, limit: 20, offset: 0 });
    });

    render(<EnrichmentView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Free Zero-Key Provider Catalog/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Run Enrichment" })).toBeNull();
  });
});
