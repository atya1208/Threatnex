import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { CertInView } from "../src/features/certin/CertInView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ADMIN_USER: AuthUser = {
  id: "u-admin",
  email: "admin@threatnex.local",
  display_name: "Admin",
  organization_id: "org-1",
  role: "admin",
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

const SAMPLE_ADVISORY = {
  id: "adv-1",
  organization_id: null,
  scope: "shared" as const,
  source_id: "src-1",
  intelligence_item_id: "item-1",
  advisory_id: "CIVN-2026-0001",
  advisory_type: "vulnerability_note" as const,
  severity: "critical" as const,
  title: "Multiple Vulnerabilities in OpenSSH",
  summary: "Apply vendor patch immediately.",
  affected_software: ["OpenSSH"],
  cve_ids: ["CVE-2026-1234"],
  original_url: "https://www.cert-in.org.in/advisory/1",
  published_at: null,
  collected_at: "2026-12-19T06:55:00Z",
  epistemic_label: "source_claim",
  triage_status: "new" as const,
  created_by_user_id: "u-admin",
  created_at: "2026-12-19T06:55:00Z",
  updated_at: "2026-12-19T06:55:00Z",
};

describe("M13 CertInView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<CertInView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to view CERT-In advisories/i)).toBeInTheDocument();
  });

  it("renders severity counts, CVE/software tags, safe links, and CSRF triage updates", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "PATCH") {
        return Promise.resolve(mockJsonResponse({ ...SAMPLE_ADVISORY, triage_status: "actionable" }));
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [SAMPLE_ADVISORY],
          total: 1,
          limit: 50,
          offset: 0,
          severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
        })
      );
    });

    render(<CertInView currentUser={ADMIN_USER} csrfToken="csrf-ci-1" />);

    await waitFor(() => {
      expect(screen.getByText("CIVN-2026-0001")).toBeInTheDocument();
    });
    const link = screen.getByRole("link", { name: "Multiple Vulnerabilities in OpenSSH" });
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("CVE-2026-1234")).toBeInTheDocument();
    expect(screen.getByText("OpenSSH")).toBeInTheDocument();
    expect(screen.getByText("source_claim")).toBeInTheDocument();
    expect(screen.getByText(/Published: Not provided/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Triage status for CIVN-2026-0001"), {
      target: { value: "actionable" },
    });

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("CIVN-2026-0001 updated to actionable.");
    });

    const patchCall = fetchMock.mock.calls.find((call) => call[1]?.method === "PATCH");
    expect(patchCall).toBeTruthy();
    const headers = patchCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-ci-1");
  });

  it("renders read-only mode for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        items: [SAMPLE_ADVISORY],
        total: 1,
        limit: 50,
        offset: 0,
        severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
      })
    );

    render(<CertInView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText(/Read-only viewer access/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Sync from Ingested Feeds" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register Advisory" })).not.toBeInTheDocument();
  });
});
