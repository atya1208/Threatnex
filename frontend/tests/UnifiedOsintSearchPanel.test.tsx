import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { UnifiedOsintSearchPanel } from "../src/features/enrichment/UnifiedOsintSearchPanel";

const ANALYST: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

const VIEWER: AuthUser = { ...ANALYST, id: "u-2", role: "viewer" };

describe("UnifiedOsintSearchPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders engine status chips, search results, safe pivot link, and saves IOC with CSRF", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
      const target = String(url);
      if (target.includes("/osint-engines")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              engines: [
                {
                  id: "virustotal",
                  display_name: "VirusTotal",
                  configured: false,
                  supported_types: ["ipv4"],
                },
              ],
            }),
            { status: 200 }
          )
        );
      }
      if (target.includes("/osint-search")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ioc_type: "ipv4",
              defanged_value: "8[.]8[.]8[.]8",
              normalized_value: "8.8.8.8",
              tlp: "tlp_amber",
              opsec_blocked: false,
              opsec_reason: null,
              results: [
                {
                  provider: "virustotal",
                  display_name: "VirusTotal",
                  configured: false,
                  status: "not_configured",
                  verdict: "unknown",
                  malicious_count: null,
                  summary: "Set VT_API_KEY in backend environment.",
                  pivot_url: "https://www.virustotal.com/gui/ip-address/8.8.8.8",
                  cached: false,
                  observed_at: "2026-12-25T10:00:00Z",
                  tags: [],
                },
              ],
            }),
            { status: 200 }
          )
        );
      }
      if (init?.method === "POST" && target.endsWith("/iocs")) {
        return Promise.resolve(new Response(JSON.stringify({ id: "ioc-1" }), { status: 201 }));
      }
      return Promise.resolve(new Response("{}", { status: 200 }));
    });

    render(<UnifiedOsintSearchPanel currentUser={ANALYST} csrfToken="csrf-osint" />);
    expect(await screen.findByText(/VirusTotal: Pivot Only/i)).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/8\.8\.8\.8/i), {
      target: { value: "8.8.8.8" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Search OSINT" }));

    expect(await screen.findByText("8[.]8[.]8[.]8")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open Pivot" })).toHaveAttribute(
      "rel",
      "noopener noreferrer"
    );

    fireEvent.click(screen.getByRole("button", { name: "Save to IOC Manager" }));
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("Saved 8[.]8[.]8[.]8 to IOC Manager.")
    );
    expect(
      fetchMock.mock.calls.some(
        ([u, i]) =>
          String(u).endsWith("/iocs") &&
          (i?.headers as Record<string, string>)?.["X-CSRF-Token"] === "csrf-osint"
      )
    ).toBe(true);
  });

  it("hides Save to IOC Manager button for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      if (String(url).includes("/osint-engines")) {
        return Promise.resolve(new Response(JSON.stringify({ engines: [] }), { status: 200 }));
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            ioc_type: "ipv4",
            defanged_value: "8[.]8[.]8[.]8",
            normalized_value: "8.8.8.8",
            tlp: "tlp_amber",
            opsec_blocked: false,
            opsec_reason: null,
            results: [],
          }),
          { status: 200 }
        )
      );
    });

    render(<UnifiedOsintSearchPanel currentUser={VIEWER} csrfToken={null} />);
    fireEvent.change(screen.getByPlaceholderText(/8\.8\.8\.8/i), {
      target: { value: "8.8.8.8" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Search OSINT" }));
    await screen.findByText("8[.]8[.]8[.]8");
    expect(screen.queryByRole("button", { name: "Save to IOC Manager" })).not.toBeInTheDocument();
  });
});
