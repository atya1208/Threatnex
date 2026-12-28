import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { DashboardView } from "../src/features/dashboard/DashboardView";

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

const ANALYST_USER: AuthUser = {
  id: "u-analyst",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

function makeSummaryPayload(auditRestricted = false) {
  return {
    kpis: {
      total_users: 7,
      active_users: 6,
      active_sessions: 3,
      audit_events_last_7d: auditRestricted ? 0 : 14,
      open_tasks: 5,
      high_priority_tasks: 2,
      total_notes: 8,
      total_sources: 6,
      enabled_sources: 4,
      total_intel_items: 15,
      failing_sources: 1,
      total_certin_advisories: 9,
      critical_high_certin_advisories: 4,
      global_feed_items: 22,
      stale_sources: 2,
      processed_intel_items: 18,
      pending_processing_items: 4,
      total_correlations: 11,
      duplicate_links: 6,
      total_bookmarks: 13,
      archived_bookmarks: 5,
      total_iocs: 25,
      high_critical_iocs: 10,
      total_import_batches: 6,
      warning_iocs: 17,
      non_routable_iocs: 19,
      enriched_iocs: 21,
      enrichment_failures: 23,
      high_risk_iocs: 27,
      unknown_risk_iocs: 29,
      total_threat_actors: 31,
      active_threat_actors: 33,
      total_malware_families: 35,
      active_malware_families: 37,
      total_campaigns: 39,
      active_campaigns: 41,
      total_vulnerabilities: 43,
      kev_vulnerabilities: 45,
      total_reports: 47,
      approved_reports: 49,
      total_hunt_cases: 51,
      active_hunt_cases: 53,
      open_recommendations: 55,
      converted_recommendations: 57,
      enabled_providers: 59,
      degraded_providers: 61,
      mapped_mitre_techniques: 63,
      total_entity_correlations: 65,
      confirmed_entity_correlations: 67,
      ai_drafts_pending_review: 69,
      local_ai_status: "healthy",
      stix_exchange_runs_total: 71,
      unread_notifications: 73,
      total_detection_rules: 75,
    },
    recent_audit_events: auditRestricted
      ? []
      : [
          {
            id: "ev-1",
            action: "settings.updated",
            actor_user_id: "u-admin",
            target_type: "user_settings",
            target_id: "u-admin",
            details: { theme: "light" },
            created_at: "2026-12-19T06:00:00Z",
          },
        ],
    audit_restricted: auditRestricted,
    system: {
      version: "0.2.2",
      database_status: "connected",
      database_latency_ms: auditRestricted ? null : 18.2,
      schema_head: "20261219_0004",
      total_migrations: 4,
    },
  };
}

describe("M06 Bento DashboardView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<DashboardView currentUser={null} />);
    fireEvent.click(screen.getByRole("tab", { name: "Dashboard" }));
    expect(screen.getByText(/Sign in to view organization KPIs/i)).toBeInTheDocument();
  });

  it("renders Bento rows and opens Audit Events & Schema Status in slide-over drawers", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(makeSummaryPayload(false)));

    render(<DashboardView currentUser={ADMIN_USER} />);
    fireEvent.click(screen.getByRole("tab", { name: "Dashboard" }));

    await waitFor(() => {
      expect(screen.getByText("Intelligence Allocation")).toBeInTheDocument();
    });
    expect(screen.getByText("Sources & Feeds")).toBeInTheDocument();
    expect(screen.getByText("Pipeline Coverage")).toBeInTheDocument();
    expect(screen.getByText("Pipeline Trend")).toBeInTheDocument();
    expect(screen.getByText("Activity Heatmap Matrix")).toBeInTheDocument();
    expect(screen.getByText("Milestones & Readiness")).toBeInTheDocument();
    expect(screen.getByText("Operational Timeline & Sync Swimlane")).toBeInTheDocument();
    expect(screen.getByLabelText("Dashboard intelligence sections")).toBeInTheDocument();
    expect(screen.getByText("Key Judgments")).toBeInTheDocument();
    expect(screen.getByText("Top Threat Actors")).toBeInTheDocument();
    expect(screen.getByText("Active Hunt Queue")).toBeInTheDocument();
    expect(screen.getByText("Saved Analyst Tasks")).toBeInTheDocument();

    // Drawers stay closed by default
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Open Audit Events drawer and close with Escape
    fireEvent.click(screen.getByRole("button", { name: /Audit Events/i }));
    expect(screen.getByRole("dialog", { name: "Recent Audit Events" })).toBeInTheDocument();
    expect(screen.getByText("settings.updated")).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Open Schema Status drawer and close with Close button
    fireEvent.click(screen.getByRole("button", { name: /Schema Status/i }));
    expect(screen.getByRole("dialog", { name: "System Schema Status" })).toBeInTheDocument();
    expect(screen.getByText("20261219_0004")).toBeInTheDocument();
    expect(screen.getByText("18.2 ms")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Close drawer/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows restricted audit notice inside the drawer for non-admin users", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(makeSummaryPayload(true)));

    render(<DashboardView currentUser={ANALYST_USER} />);
    fireEvent.click(screen.getByRole("tab", { name: "Dashboard" }));

    await waitFor(() => {
      expect(screen.getAllByText("Restricted").length).toBeGreaterThanOrEqual(1);
    });

    fireEvent.click(screen.getByRole("button", { name: /Audit Events/i }));
    expect(
      screen.getByText(/Admin role required to inspect organization audit events/i)
    ).toBeInTheDocument();
  });

  it("renders error alert when dashboard request fails", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse({ detail: "boom" }, 500));

    render(<DashboardView currentUser={ADMIN_USER} />);
    fireEvent.click(screen.getByRole("tab", { name: "Dashboard" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("HTTP 500");
    });
  });
});
