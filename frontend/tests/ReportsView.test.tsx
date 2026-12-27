import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { ReportsView } from "../src/features/reports/ReportsView";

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
  role: "viewer",
};

const TEMPLATES = [
  {
    key: "ioc_infrastructure",
    name: "IOC & Infrastructure Report",
    category: "Tactical",
    description: "Indicator dossier",
    recommended_contexts: ["ioc"],
    default_visuals: { style: "monochrome_print" },
    section_count: 2,
  },
];

const SUMMARY = {
  id: "rpt-1",
  parent_report_id: null,
  report_number: "TNX-RPT-2026-0001",
  template_key: "ioc_infrastructure",
  title: "C2 Infrastructure Report",
  subtitle: null,
  workflow_status: "draft",
  version_number: 1,
  classification: "tlp_amber",
  confidence: 65,
  epistemic_label: "analyst_assessment",
  source_context_type: "ioc",
  source_context_id: "ioc-1",
  is_preserved: false,
  evidence_count: 1,
  export_count: 0,
  updated_at: "2026-12-19T12:00:00Z",
};

const DETAIL = {
  ...SUMMARY,
  handling_note: null,
  review_notes: null,
  reviewed_at: null,
  approved_at: null,
  sections: [
    {
      id: "s-1",
      key: "exec_summary",
      heading: "Executive Summary",
      body: "Initial summary",
      epistemic_label: "analyst_assessment",
      enabled: true,
      order: 0,
    },
    {
      id: "s-2",
      key: "enrichment",
      heading: "Passive Enrichment",
      body: "Not Established / Not Available",
      epistemic_label: "source_claim",
      enabled: true,
      order: 1,
    },
  ],
  detection_artifacts: [],
  visuals_config: { style: "monochrome_print" },
  evidence_links: [
    {
      id: "ev-1",
      citation_key: "E-01",
      entity_type: "ioc",
      title_snapshot: "IPV4: 198[.]51[.]100[.]5",
      source_name_snapshot: "Sensor",
      reference_url_snapshot: "https://example.org/ref",
      defanged_indicator_snapshot: "198[.]51[.]100[.]5",
      observed_at_snapshot: null,
      collected_at_snapshot: "2026-12-19T12:00:00Z",
      epistemic_label: "observed_fact",
      confidence: 80,
      excerpt: null,
    },
  ],
  versions: [],
  export_jobs: [],
  visuals_data: {
    has_evidence: true,
    evidence_count: 1,
    process_flow_nodes: [
      { label: "Executive Summary", key: "exec_summary" },
      { label: "Passive Enrichment", key: "enrichment" },
    ],
    source_coverage: [{ label: "ioc", count: 1 }],
  },
};

describe("P2 ReportsView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders template gallery, reorders sections, adds artifact, and keeps defanged IOC non-clickable", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
      const u = String(url);
      if (u.endsWith("/reports/templates")) return mockJsonResponse(TEMPLATES);
      if (u.endsWith("/reports/rpt-1")) return mockJsonResponse(DETAIL);
      return mockJsonResponse({
        items: [SUMMARY],
        counts: { total: 1, draft: 1, reviewed: 0, approved: 0, superseded: 0, total_exports: 0 },
      });
    });

    render(<ReportsView currentUser={ANALYST_USER} csrfToken="csrf-p2" />);

    await waitFor(() => {
      expect(screen.getByText(/Create Report from Template Gallery/i)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Open / Edit" })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Open / Edit" }));
    await waitFor(() => {
      expect(screen.getByDisplayValue("Executive Summary")).toBeInTheDocument();
    });

    // Reorder section down
    const downBtns = screen.getAllByRole("button", { name: "Down" });
    fireEvent.click(downBtns[0]);

    // Evidence tab: defanged IOC is NOT an <a> link, external ref has rel="noopener noreferrer"
    fireEvent.click(screen.getByRole("tab", { name: "EVIDENCE" }));
    await waitFor(() => {
      expect(screen.getByText("198[.]51[.]100[.]5")).toBeInTheDocument();
    });
    expect(screen.getByText("198[.]51[.]100[.]5").tagName.toLowerCase()).not.toBe("a");
    expect(screen.getByRole("link", { name: "External Reference" })).toHaveAttribute(
      "rel",
      "noopener noreferrer"
    );

    // Artifacts tab: add plain-text detection draft
    fireEvent.click(screen.getByRole("tab", { name: "ARTIFACTS" }));
    fireEvent.change(screen.getByPlaceholderText("Rule Title"), {
      target: { value: "Sigma C2 Rule" },
    });
    fireEvent.change(screen.getByPlaceholderText("Plain-text detection rule draft..."), {
      target: { value: "title: C2" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Detection Draft" }));
    expect(screen.getByText("Sigma C2 Rule")).toBeInTheDocument();
  });

  it("restricts viewers to read-only and blocks draft exports", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
      const u = String(url);
      if (u.endsWith("/reports/templates")) return mockJsonResponse(TEMPLATES);
      if (u.endsWith("/reports/rpt-1")) return mockJsonResponse(DETAIL);
      return mockJsonResponse({
        items: [SUMMARY],
        counts: { total: 1, draft: 1, reviewed: 0, approved: 0, superseded: 0, total_exports: 0 },
      });
    });

    render(<ReportsView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Open / Edit" })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Open / Edit" }));
    await waitFor(() => {
      expect(screen.getByText(/Viewers may only export approved reports/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Create Report Draft" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Export DOCX" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Mark Reviewed" })).not.toBeInTheDocument();
  });
});
