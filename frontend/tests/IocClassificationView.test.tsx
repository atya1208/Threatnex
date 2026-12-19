import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { IocClassificationView } from "../src/features/ioc-classification/IocClassificationView";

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

const SAMPLE_SUMMARY = {
  total_iocs: 5,
  by_validation_status: { valid: 2, warning: 3 },
  by_network_scope: { public: 2, private: 2, reserved: 1 },
  by_subtype: { public_ipv4: 2, private_rfc1918: 2, documentation_ip: 1 },
  top_warnings: { non_routable_ip: 3 },
};

describe("M21 IocClassificationView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<IocClassificationView currentUser={null} csrfToken={null} />);
    expect(
      screen.getByText(/Sign in to inspect IOC validation and classification metrics/i)
    ).toBeInTheDocument();
  });

  it("runs offline inspect with CSRF and renders defanged results non-clickably", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes("/ioc-classification/inspect") && init?.method === "POST") {
        return Promise.resolve(
          mockJsonResponse({
            classifier_version: "m21.1",
            summary: {
              total: 1,
              valid: 0,
              warning: 1,
              invalid: 0,
              by_type: { ipv4: 1 },
              by_subtype: { private_rfc1918: 1 },
            },
            results: [
              {
                raw_value: "10.0.0.1",
                validation_status: "warning",
                detected_ioc_type: "ipv4",
                normalized_value: "10.0.0.1",
                defanged_value: "10[.]0[.]0[.]1",
                ioc_subtype: "private_rfc1918",
                network_scope: "private",
                is_routable: false,
                warnings: [{ code: "non_routable_ip", message: "Private IP" }],
                metadata: {},
                error_message: null,
              },
            ],
          })
        );
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_SUMMARY));
    });

    const { container } = render(
      <IocClassificationView currentUser={ANALYST_USER} csrfToken="csrf-m21" />
    );

    await waitFor(() => {
      expect(screen.getByText("non_routable_ip: 3")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Indicators/i), { target: { value: "10.0.0.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Validate & Classify" }));

    await waitFor(() => {
      expect(screen.getByText("10[.]0[.]0[.]1")).toBeInTheDocument();
    });
    expect(screen.getByText(/private \(non-routable\)/i)).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(0);

    const inspectCall = fetchSpy.mock.calls.find(([u]) =>
      String(u).includes("/ioc-classification/inspect")
    );
    expect(inspectCall).toBeDefined();
    const headers = (inspectCall?.[1]?.headers ?? {}) as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-m21");
  });

  it("hides Reclassify Stored IOCs button for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(SAMPLE_SUMMARY));

    render(<IocClassificationView currentUser={VIEWER_USER} csrfToken="csrf-v" />);
    await waitFor(() => {
      expect(screen.getByText("non_routable_ip: 3")).toBeInTheDocument();
    });
    expect(
      screen.queryByRole("button", { name: "Reclassify Stored IOCs" })
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Validate & Classify" })).toBeInTheDocument();
  });
});
