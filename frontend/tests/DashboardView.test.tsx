import { cleanup, render, screen, waitFor } from "@testing-library/react";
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

describe("M06 DashboardView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<DashboardView currentUser={null} />);
    expect(screen.getByText(/Sign in to view organization KPIs/i)).toBeInTheDocument();
  });

  it("renders org KPIs, schema info, and recent audit events for admins", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        kpis: {
          total_users: 7,
          active_users: 6,
          active_sessions: 3,
          audit_events_last_7d: 14,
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
        recent_audit_events: [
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
        audit_restricted: false,
        system: {
          version: "0.2.2",
          database_status: "connected",
          database_latency_ms: 18.2,
          schema_head: "20261219_0004",
          total_migrations: 4,
        },
      })
    );

    render(<DashboardView currentUser={ADMIN_USER} />);

    await waitFor(() => {
      expect(screen.getAllByText("14").length).toBeGreaterThan(0);
    });
    expect(screen.getAllByText("7").length).toBeGreaterThan(0);
    expect(screen.getByText("20261219_0004")).toBeInTheDocument();
    expect(screen.getByText("18.2 ms")).toBeInTheDocument();
    expect(screen.getByText("settings.updated")).toBeInTheDocument();
    expect(screen.getByText("Open Tasks")).toBeInTheDocument();
    expect(screen.getByText("High-Priority Tasks")).toBeInTheDocument();
    expect(screen.getByText("Analyst Notes")).toBeInTheDocument();
    expect(screen.getAllByText("8").length).toBeGreaterThan(0);
    expect(screen.getByText("Total Sources")).toBeInTheDocument();
    expect(screen.getByText("Enabled Sources")).toBeInTheDocument();
    expect(screen.getByText("Intel Items")).toBeInTheDocument();
    expect(screen.getAllByText("15").length).toBeGreaterThan(0);
    expect(screen.getByText("Failing Sources")).toBeInTheDocument();
    expect(screen.getByText("CERT-In Advisories")).toBeInTheDocument();
    expect(screen.getAllByText("9").length).toBeGreaterThan(0);
    expect(screen.getByText("CERT-In Crit/High")).toBeInTheDocument();
    expect(screen.getByText("Global Feed Items")).toBeInTheDocument();
    expect(screen.getAllByText("22").length).toBeGreaterThan(0);
    expect(screen.getByText("Stale Sources")).toBeInTheDocument();
    expect(screen.getByText("Processed Items")).toBeInTheDocument();
    expect(screen.getAllByText("18").length).toBeGreaterThan(0);
    expect(screen.getByText("Pending Processing")).toBeInTheDocument();
    expect(screen.getByText("Correlations")).toBeInTheDocument();
    expect(screen.getAllByText("11").length).toBeGreaterThan(0);
    expect(screen.getByText("Duplicate Links")).toBeInTheDocument();
    expect(screen.getByText("Bookmarks")).toBeInTheDocument();
    expect(screen.getAllByText("13").length).toBeGreaterThan(0);
    expect(screen.getByText("Archived Bookmarks")).toBeInTheDocument();
    expect(screen.getByText("Total IOCs")).toBeInTheDocument();
    expect(screen.getAllByText("25").length).toBeGreaterThan(0);
    expect(screen.getByText("High/Critical IOCs")).toBeInTheDocument();
    expect(screen.getByText("Import Batches")).toBeInTheDocument();
    expect(screen.getByText("Warning IOCs")).toBeInTheDocument();
    expect(screen.getByText("Non-Routable IOCs")).toBeInTheDocument();
    expect(screen.getByText("Enriched IOCs")).toBeInTheDocument();
    expect(screen.getByText("Enrichment Failures")).toBeInTheDocument();
    expect(screen.getByText("High-Risk IOCs")).toBeInTheDocument();
    expect(screen.getByText("Unknown-Risk IOCs")).toBeInTheDocument();
    expect(screen.getByText("Threat Actors")).toBeInTheDocument();
    expect(screen.getByText("Active Threat Actors")).toBeInTheDocument();
    expect(screen.getByText("Malware Families")).toBeInTheDocument();
    expect(screen.getByText("Active Malware")).toBeInTheDocument();
    expect(screen.getByText("Campaigns")).toBeInTheDocument();
    expect(screen.getByText("Active Campaigns")).toBeInTheDocument();
    expect(screen.getByText("Vulnerabilities")).toBeInTheDocument();
    expect(screen.getAllByText("43").length).toBeGreaterThan(0);
    expect(screen.getByText("KEV CVEs")).toBeInTheDocument();
    expect(screen.getAllByText("45").length).toBeGreaterThan(0);
    expect(screen.getByText("Reports")).toBeInTheDocument();
    expect(screen.getAllByText("47").length).toBeGreaterThan(0);
    expect(screen.getByText("Approved Reports")).toBeInTheDocument();
    expect(screen.getAllByText("49").length).toBeGreaterThan(0);
    expect(screen.getByText("Hunt Cases")).toBeInTheDocument();
    expect(screen.getAllByText("51").length).toBeGreaterThan(0);
    expect(screen.getByText("Active Hunts")).toBeInTheDocument();
    expect(screen.getAllByText("53").length).toBeGreaterThan(0);
    expect(screen.getByText("Open Topics")).toBeInTheDocument();
    expect(screen.getAllByText("55").length).toBeGreaterThan(0);
    expect(screen.getByText("Converted Topics")).toBeInTheDocument();
    expect(screen.getAllByText("57").length).toBeGreaterThan(0);
    expect(screen.getByText("Enabled Providers")).toBeInTheDocument();
    expect(screen.getAllByText("59").length).toBeGreaterThan(0);
    expect(screen.getByText("Degraded Providers")).toBeInTheDocument();
    expect(screen.getAllByText("61").length).toBeGreaterThan(0);
    expect(screen.getByText("ATT&CK Mapped")).toBeInTheDocument();
    expect(screen.getAllByText("63").length).toBeGreaterThan(0);
    expect(screen.getByText("AI Drafts Pending")).toBeInTheDocument();
    expect(screen.getAllByText("69").length).toBeGreaterThan(0);
    expect(screen.getByText("Local AI Status")).toBeInTheDocument();
    expect(screen.getByText("Top Recommended Topics")).toBeInTheDocument();
  });

  it("shows restricted audit notice for non-admin users", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({
        kpis: {
          total_users: 3,
          active_users: 3,
          active_sessions: 1,
          audit_events_last_7d: 0,
          open_tasks: 1,
          high_priority_tasks: 0,
          total_notes: 2,
          total_sources: 6,
          enabled_sources: 6,
          total_intel_items: 0,
          failing_sources: 0,
          total_certin_advisories: 0,
          critical_high_certin_advisories: 0,
          global_feed_items: 0,
          stale_sources: 0,
          processed_intel_items: 0,
          pending_processing_items: 0,
          total_correlations: 0,
          duplicate_links: 0,
          total_bookmarks: 0,
          archived_bookmarks: 0,
          total_iocs: 0,
          high_critical_iocs: 0,
          total_import_batches: 0,
          warning_iocs: 0,
          non_routable_iocs: 0,
          enriched_iocs: 0,
          enrichment_failures: 0,
          high_risk_iocs: 0,
          unknown_risk_iocs: 0,
          total_threat_actors: 0,
          active_threat_actors: 0,
          total_malware_families: 0,
          active_malware_families: 0,
          total_campaigns: 0,
          active_campaigns: 0,
          total_vulnerabilities: 0,
          kev_vulnerabilities: 0,
          total_reports: 0,
          approved_reports: 0,
          total_hunt_cases: 0,
          active_hunt_cases: 0,
          open_recommendations: 0,
          converted_recommendations: 0,
          enabled_providers: 0,
          degraded_providers: 0,
          mapped_mitre_techniques: 0,
          total_entity_correlations: 0,
          confirmed_entity_correlations: 0,
          ai_drafts_pending_review: 0,
          local_ai_status: "disabled",
          stix_exchange_runs_total: 0,
          unread_notifications: 0,
          total_detection_rules: 0,
        },
        recent_audit_events: [],
        audit_restricted: true,
        system: {
          version: "0.2.2",
          database_status: "connected",
          database_latency_ms: null,
          schema_head: "20261219_0004",
          total_migrations: 4,
        },
      })
    );

    render(<DashboardView currentUser={ANALYST_USER} />);

    await waitFor(() => {
      expect(screen.getByText("Restricted")).toBeInTheDocument();
    });
    expect(
      screen.getByText(/Admin role required to inspect organization audit events/i)
    ).toBeInTheDocument();
  });

  it("renders error alert when dashboard request fails", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse({ detail: "boom" }, 500));

    render(<DashboardView currentUser={ADMIN_USER} />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("HTTP 500");
    });
  });
});
