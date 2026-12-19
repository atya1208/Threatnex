import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { MitreExplorerView } from "../src/features/mitre/MitreExplorerView";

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

const TACTIC_NAMES = [
  ["TA0043", "Reconnaissance"],
  ["TA0042", "Resource Development"],
  ["TA0001", "Initial Access"],
  ["TA0002", "Execution"],
  ["TA0003", "Persistence"],
  ["TA0004", "Privilege Escalation"],
  ["TA0005", "Stealth"],
  ["TA0112", "Defense Impairment"],
  ["TA0006", "Credential Access"],
  ["TA0007", "Discovery"],
  ["TA0008", "Lateral Movement"],
  ["TA0009", "Collection"],
  ["TA0011", "Command and Control"],
  ["TA0010", "Exfiltration"],
  ["TA0040", "Impact"],
];

const SAMPLE_MATRIX = {
  domain: "enterprise",
  attack_version: "v20.1",
  catalog_scope: "curated_starter",
  scope_note: "Starter subset of Enterprise ATT&CK v20.1.",
  total_techniques: 22,
  total_mapped_techniques: 1,
  platforms_available: ["Linux", "SaaS", "Windows"],
  tactics: TACTIC_NAMES.map(([id, name], idx) => ({
    tactic_id: id,
    name,
    short_name: name.toLowerCase().replace(/\s+/g, "-"),
    description: null,
    display_order: idx + 1,
    techniques:
      id === "TA0002"
        ? [
            {
              technique_id: "T1699",
              parent_technique_id: null,
              is_subtechnique: false,
              name: "Direct Prompt Injection",
              platforms: ["SaaS"],
              is_deprecated: false,
              is_revoked: false,
              catalog_source: "curated_starter",
              explicit_mapping_count: 1,
              entity_array_count: 0,
              total_coverage_count: 1,
            },
          ]
        : [],
  })),
};

const SAMPLE_DETAIL = {
  technique_id: "T1699",
  parent_technique_id: null,
  is_subtechnique: false,
  domain: "enterprise",
  name: "Direct Prompt Injection",
  tactic_ids: ["TA0002"],
  platforms: ["SaaS"],
  description: "Craft direct inputs instructing an AI model to bypass policies.",
  detection_guidance: "Log tool invocations.",
  attack_version: "v20.1",
  catalog_source: "curated_starter",
  reference_url: "https://attack.mitre.org/techniques/T1699/",
  subtechniques: [],
  mappings: [
    {
      id: "m-1",
      is_shared: false,
      technique_id: "T1699",
      tactic_id: "TA0002",
      entity_type: "ioc",
      target_id: "ioc-1",
      target_label: "prompt[.]bad[.]test",
      target_defanged_value: "prompt[.]bad[.]test",
      source_record_present: true,
      source_name: "IR Team",
      source_reference_url: null,
      evidence_summary: "Observed injected payload.",
      confidence: 70,
      epistemic_label: "analyst_assessment",
      observed_at: null,
      created_at: "2026-12-19T12:00:00Z",
    },
  ],
  entity_array_refs: [],
};

describe("M28 MitreExplorerView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders all 15 v20.1 tactics, honest starter banner, technique inspector, and non-clickable defanged IOC", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/mitre/techniques/T1699")) return mockJsonResponse(SAMPLE_DETAIL);
      return mockJsonResponse(SAMPLE_MATRIX);
    });

    render(<MitreExplorerView currentUser={ANALYST_USER} csrfToken="csrf-m28" />);

    await waitFor(() => {
      expect(screen.getByLabelText("Catalog scope")).toHaveTextContent("15 Enterprise Tactics");
    });
    expect(screen.getByText("Stealth")).toBeInTheDocument();
    expect(screen.getByText("Defense Impairment")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /T1699 Direct Prompt Injection/i }));
    await waitFor(() => {
      expect(screen.getByLabelText("Technique inspector")).toBeInTheDocument();
    });
    expect(screen.getByText("prompt[.]bad[.]test")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /prompt/i })).not.toBeInTheDocument();
    expect(screen.getByText("Observed injected payload.")).toBeInTheDocument();
  });

  it("hides catalog admin and mapping mutation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/mitre/techniques/T1699")) return mockJsonResponse(SAMPLE_DETAIL);
      return mockJsonResponse(SAMPLE_MATRIX);
    });

    render(<MitreExplorerView currentUser={VIEWER_USER} csrfToken="csrf-v" />);

    await waitFor(() => {
      expect(screen.getByText("Defense Impairment")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Seed Starter Catalog" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save Mapping" })).not.toBeInTheDocument();
  });
});
