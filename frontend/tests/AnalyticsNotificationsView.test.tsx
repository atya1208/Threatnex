import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AnalyticsView } from "../src/features/analytics/AnalyticsView";
import { NotificationsView } from "../src/features/notifications/NotificationsView";

const adminUser = {
  id: "u-admin",
  organization_id: "org-1",
  email: "admin@threatnex.local",
  display_name: "Admin",
  role: "admin" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-19T00:00:00Z",
};

const viewerUser = { ...adminUser, id: "u-viewer", role: "viewer" as const };

describe("AnalyticsView & NotificationsView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders real SVG analytics charts and window switch", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          window_days: 30,
          generated_at_utc: "2026-12-20T00:00:00Z",
          daily_intake_trend: [{ date: "2026-12-19", intel_items: 3, iocs: 2, advisories: 1 }],
          ioc_by_type_and_severity: {},
          source_reliability_distribution: { A: 2, B: 1, C: 0, D: 0, E: 0, F: 0 },
          top_mitre_techniques: [{ technique_id: "T1059", count: 4 }],
          report_workflow_breakdown: { draft: 2 },
          hunt_case_status_breakdown: { open: 1 },
          ai_review_breakdown: { draft_unreviewed: 1 },
        }),
        { status: 200 }
      )
    );

    render(<AnalyticsView />);
    expect(await screen.findByText("T1059")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Daily intelligence intake/i })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Source reliability/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeInTheDocument();
  });

  it("renders notifications, evaluates, and hides admin rule form for viewers", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/evaluate") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            rules_evaluated: 1,
            notifications_created: 1,
            webhooks_sent: 0,
            webhooks_failed: 0,
          }),
          { status: 200 }
        );
      }
      if (url.includes("/rules")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response(
        JSON.stringify([
          {
            id: "n-1",
            event_type: "kev_vuln",
            severity: "critical",
            title: "KEV CVE-2026-9999",
            message: "Known exploited vulnerability",
            delivery_status: "in_app_unread",
            created_at: "2026-12-20T00:00:00Z",
          },
        ]),
        { status: 200 }
      );
    });

    const { unmount } = render(<NotificationsView currentUser={adminUser} csrfToken="csrf-1" />);
    expect(await screen.findByText("KEV CVE-2026-9999")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add Rule" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Run Evaluation" }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u]) => String(u).includes("/evaluate"))).toBe(true)
    );
    unmount();

    render(<NotificationsView currentUser={viewerUser} csrfToken={null} />);
    await screen.findByText("KEV CVE-2026-9999");
    expect(screen.queryByRole("button", { name: "Run Evaluation" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Add Rule" })).toBeNull();
  });
});
