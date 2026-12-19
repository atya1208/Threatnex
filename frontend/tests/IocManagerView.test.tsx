import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { IocManagerView } from "../src/features/iocs/IocManagerView";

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

const SAMPLE_IOCS = {
  items: [
    {
      id: "ioc-1",
      organization_id: "org-1",
      ioc_type: "url",
      raw_value: "https://evil.example.org/payload",
      normalized_value: "https://evil.example.org/payload",
      defanged_value: "hxxps://evil[.]example[.]org/payload",
      source_name: "Internal SOC",
      source_reference_url: "https://advisory.example.org/ref-1",
      status: "active",
      severity: "critical",
      confidence: 90,
      classification: "tlp_red",
      epistemic_label: "observed_fact",
      tags: ["c2", "dropper"],
      description: "Observed staging URL",
      first_seen_at: null,
      last_seen_at: null,
      sighting_count: 3,
      created_at: "2026-12-19T10:00:00Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  facets: {
    by_type: { url: 1 },
    by_status: { active: 1 },
    by_severity: { critical: 1 },
  },
};

describe("M19 IocManagerView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<IocManagerView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to manage organization IOCs/i)).toBeInTheDocument();
  });

  it("renders defanged IOC as non-clickable text and links only source reference safely", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      if (init?.method === "POST" && String(input).includes("/iocs")) {
        return Promise.resolve(mockJsonResponse(SAMPLE_IOCS.items[0], 201));
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_IOCS));
    });

    const { container } = render(
      <IocManagerView currentUser={ANALYST_USER} csrfToken="csrf-m19" />
    );

    await waitFor(() => {
      expect(screen.getByText("hxxps://evil[.]example[.]org/payload")).toBeInTheDocument();
    });

    // Only the source Reference link is an <a> tag — NEVER the IOC value!
    const anchors = Array.from(container.querySelectorAll("a"));
    expect(anchors).toHaveLength(1);
    expect(anchors[0]).toHaveTextContent("Reference");
    expect(anchors[0]).toHaveAttribute("href", "https://advisory.example.org/ref-1");
    expect(anchors[0]).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText(/First seen: Not provided/i)).toBeInTheDocument();
    expect(screen.getByText(/sightings: 3/i)).toBeInTheDocument();

    // Submit create form with CSRF header
    fireEvent.change(screen.getByLabelText(/IOC Value/i), {
      target: { value: "198[.]51[.]100[.]12" },
    });
    fireEvent.change(screen.getByLabelText(/Source Name/i), {
      target: { value: "SOC Sensor" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add IOC" }));

    await waitFor(() => {
      const postCall = fetchSpy.mock.calls.find(
        ([u, i]) => String(u).includes("/iocs") && i?.method === "POST"
      );
      expect(postCall).toBeDefined();
      const headers = (postCall?.[1]?.headers ?? {}) as Record<string, string>;
      expect(headers["X-CSRF-Token"]).toBe("csrf-m19");
    });
  });

  it("hides create, edit, and delete controls for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(SAMPLE_IOCS));

    render(<IocManagerView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText("hxxps://evil[.]example[.]org/payload")).toBeInTheDocument();
    });

    expect(screen.queryByRole("button", { name: "Add IOC" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Defanged" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export Defanged CSV" })).toBeInTheDocument();
  });
});
