import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { EnrichmentView } from "../src/features/enrichment/EnrichmentView";
import { IntegrationsOverviewPanel } from "../src/features/enrichment/IntegrationsOverviewPanel";

function mockJson(payload: unknown, status = 200): Response {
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

describe("TLP:RED & Integration Security Guards", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("blocks outbound enrichment lookups and external pivots under TLP:RED", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/enrichment/providers")) return mockJson({ providers: [] });
      if (url.endsWith("/enrichment/osint-engines")) return mockJson({ engines: [] });
      if (url.includes("/enrichment/runs")) return mockJson({ items: [], total: 0 });
      if (url.includes("/enrichment/catalog")) return mockJson({ items: [], total: 0 });
      if (url.includes("/iocs?limit=100")) {
        return mockJson({
          items: [{ id: "ioc-1", ioc_type: "domain", defanged_value: "bad[.]example" }],
          total: 1,
        });
      }
      return mockJson({});
    });

    const { container } = render(
      <EnrichmentView currentUser={ANALYST_USER} csrfToken="csrf-test" />
    );

    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalled();
    });

    const tlpSelect = screen.getByDisplayValue(/AMBER|CLEAR|GREEN/i);
    fireEvent.change(tlpSelect, { target: { value: "tlp_red" } });

    expect(
      await screen.findByText(/TLP:RED — External lookups & pivots blocked/i)
    ).toBeInTheDocument();

    // No POST mutation calls to osint-search or shodan
    const mutationCalls = fetchSpy.mock.calls.filter(
      ([input, init]) =>
        init?.method === "POST" &&
        (String(input).includes("/osint-search") || String(input).includes("/shodan"))
    );
    expect(mutationCalls).toHaveLength(0);

    // No plaintext password inputs or auth tokens in localStorage
    expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(window.localStorage.length).toBe(0);
  });

  it("keeps IntegrationsOverviewPanel strictly read-only for viewer with zero secret inputs", () => {
    const { container } = render(<IntegrationsOverviewPanel role={VIEWER_USER.role as "viewer"} />);
    expect(screen.queryByRole("button", { name: "Configure" })).not.toBeInTheDocument();
    const inspectButtons = screen.getAllByRole("button", { name: "Inspect" });
    expect(inspectButtons).toHaveLength(5);
    fireEvent.click(inspectButtons[0]);
    expect(screen.getByText(/Read-only \(viewer\)/i)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Save Preview Settings" })
    ).not.toBeInTheDocument();
    expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(container.querySelectorAll("a")).toHaveLength(0);
    expect(window.localStorage.length).toBe(0);
  });
});
