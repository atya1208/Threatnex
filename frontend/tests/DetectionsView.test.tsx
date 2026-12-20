import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DetectionsView } from "../src/features/detections/DetectionsView";

const analystUser = {
  id: "u-analyst",
  organization_id: "org-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  role: "analyst" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-19T00:00:00Z",
};

const viewerUser = { ...analystUser, id: "u-viewer", role: "viewer" as const };

const sampleRule = {
  id: "det-1",
  rule_code: "TNX-YARA-001",
  title: "Demo Beacon Rule",
  rule_format: "yara",
  rule_content: "rule demo_beacon { condition: true }",
  severity: "high",
  status: "draft",
  epistemic_label: "analyst_draft",
  tlp: "tlp_amber",
  mitre_technique_ids: ["T1071"],
  linked_entity_type: "malware",
  linked_entity_id: null,
  author_notes: null,
  validation_warnings: [],
  created_at: "2026-12-20T00:00:00Z",
  updated_at: "2026-12-20T00:00:00Z",
};

describe("DetectionsView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders rule table, plain-text code viewer, format-aware exports, and validate draft flow", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/detections/validate")) {
        return new Response(
          JSON.stringify({
            rule_format: "yara",
            status: "invalid",
            parser_mode: "offline_structural_static",
            limitation_note: "Conservative offline static structural validation only.",
            diagnostics: [
              {
                severity: "error",
                code: "yara.missing_condition",
                message: "YARA rule is missing a required 'condition:' section.",
                suggestion: "Add 'condition:' followed by a boolean expression.",
                line: 1,
                column: 1,
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (init?.method === "POST") {
        return new Response(JSON.stringify(sampleRule), { status: 201 });
      }
      return new Response(JSON.stringify([sampleRule]), { status: 200 });
    });

    render(<DetectionsView currentUser={analystUser} csrfToken="csrf-1" />);
    expect(await screen.findByText("Demo Beacon Rule")).toBeInTheDocument();
    expect(screen.getByText("Analyst Draft")).toBeInTheDocument();
    expect(screen.getByText("rule demo_beacon { condition: true }")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Export .yar" })).toHaveAttribute(
      "href",
      expect.stringContaining("/api/v1/detections/det-1/export?ext=yar")
    );
    expect(screen.getByRole("link", { name: "Export .yara" })).toHaveAttribute(
      "href",
      expect.stringContaining("/api/v1/detections/det-1/export?ext=yara")
    );

    fireEvent.click(screen.getByRole("button", { name: "New Detection Rule" }));
    fireEvent.change(screen.getByLabelText("Rule Code"), { target: { value: "TNX-YARA-002" } });
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Second Rule" } });
    fireEvent.change(screen.getByLabelText(/Rule Content/i), {
      target: { value: "rule second { condition: true }" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Validate Draft" }));
    expect(await screen.findByText(/Validation Status: Invalid/i)).toBeInTheDocument();
    expect(screen.getByText(/L1:C1/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save Rule" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([url, init]) => !String(url).endsWith("/validate") && init?.method === "POST"
        )
      ).toBe(true)
    );
  });

  it("hides mutation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify([sampleRule]), { status: 200 })
    );
    render(<DetectionsView currentUser={viewerUser} csrfToken={null} />);
    await screen.findByText("Demo Beacon Rule");
    expect(screen.queryByRole("button", { name: "New Detection Rule" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Activate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });
});
