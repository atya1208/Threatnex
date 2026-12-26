import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../../auth/types";
import { EnrichmentView } from "../EnrichmentView";

function mockJson(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ANALYST_USER: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

function setupMocks() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
    const target = String(url);
    if (target.includes("/enrichment/providers")) {
      return Promise.resolve(
        mockJson({
          providers: [
            {
              id: "rdap",
              display_name: "RDAP",
              supported_ioc_types: ["ipv4", "ipv6", "domain"],
              opsec_mode: "public",
              ttl_hours: 24,
              zero_key: true,
              endpoint_hint: "",
              limitations: "",
            },
          ],
        })
      );
    }
    if (target.includes("/enrichment/osint-engines")) {
      return Promise.resolve(
        mockJson({
          engines: [
            { id: "virustotal", display_name: "VirusTotal", configured: true, supported_types: ["ipv4", "hash"] },
            { id: "shodan", display_name: "Shodan", configured: false, supported_types: ["ipv4"] },
          ],
        })
      );
    }
    if (target.includes("/enrichment/runs")) {
      return Promise.resolve(
        mockJson({
          items: [
            {
              id: "run-1",
              ioc_id: "ioc-1",
              ioc_type: "ipv4",
              ioc_defanged_value: "93[.]184[.]216[.]34",
              providers_requested: ["rdap"],
              status: "ok",
              succeeded_count: 1,
              no_data_count: 0,
              unsupported_count: 0,
              failed_count: 0,
              duration_ms: 120,
              started_at: "2026-12-26T10:00:00Z",
              finished_at: "2026-12-26T10:00:01Z",
            },
          ],
        })
      );
    }
    if (target.includes("/enrichment/catalog")) {
      return Promise.resolve(mockJson({ items: [] }));
    }
    if (target.includes("/enrichment/health")) {
      return Promise.resolve(
        mockJson({
          total_providers: 1,
          enabled_count: 1,
          healthy_count: 1,
          degraded_or_rate_limited: 0,
          disabled_count: 0,
          missing_key_count: 0,
        })
      );
    }
    if (target.includes("/iocs")) {
      return Promise.resolve(mockJson({ items: [] }));
    }
    return Promise.resolve(mockJson({}));
  });
}

describe("M22 EnrichmentView 3-Tab Analyst Workspace", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("filters engines by IPv4 vs SHA256 and blocks live calls & pivots on TLP:RED", async () => {
    setupMocks();
    render(<EnrichmentView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    const input = await screen.findByPlaceholderText(/93\[\.\]184\[\.\]216\[\.\]34/i);
    fireEvent.change(input, { target: { value: "93[.]184[.]216[.]34" } });

    await waitFor(() => {
      expect(screen.getByText("Type: ipv4")).toBeInTheDocument();
    });
    expect(screen.getByText(/Shodan: Pivot Only/i)).toBeInTheDocument();
    expect(screen.queryByText(/MalwareBazaar/i)).not.toBeInTheDocument();

    // Switch to SHA256 hash
    fireEvent.change(input, { target: { value: "a".repeat(64) } });
    expect(screen.getByText("Type: hash_sha256")).toBeInTheDocument();
    expect(screen.getByText(/MalwareBazaar: Pivot Only/i)).toBeInTheDocument();
    expect(screen.queryByText(/Shodan: Pivot Only/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/RDAP: Configured/i)).not.toBeInTheDocument();

    // Select TLP:RED -> live calls and pivot buttons blocked
    fireEvent.change(screen.getByLabelText("TLP classification"), {
      target: { value: "tlp_red" },
    });
    expect(screen.getByText(/External lookups & pivots blocked/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Enrich & Search" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "VT" })).toBeDisabled();
  });

  it("switches across all 3 tabs while preserving indicator input and opens run drawer", async () => {
    setupMocks();
    render(<EnrichmentView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    const input = await screen.findByPlaceholderText(/93\[\.\]184\[\.\]216\[\.\]34/i);
    fireEvent.change(input, { target: { value: "93.184.216.34" } });

    // Switch to Run History tab and open payload drawer
    fireEvent.click(screen.getByRole("tab", { name: /Run History/i }));
    expect(screen.getByText("Recent Enrichment Runs")).toBeInTheDocument();
    fireEvent.click(screen.getByText("93[.]184[.]216[.]34"));
    expect(screen.getByRole("dialog", { name: "Enrichment run payload drawer" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Switch to Providers & Keys tab
    fireEvent.click(screen.getByRole("tab", { name: /Providers & Keys/i }));
    expect(screen.getByText("Zero-Key Passive Catalog")).toBeInTheDocument();

    // Back to Enrich & Search -> input preserved
    fireEvent.click(screen.getByRole("tab", { name: "Enrich & Search" }));
    expect(
      (screen.getByPlaceholderText(/93\[\.\]184\[\.\]216\[\.\]34/i) as HTMLInputElement).value
    ).toBe("93.184.216.34");
  });
});
