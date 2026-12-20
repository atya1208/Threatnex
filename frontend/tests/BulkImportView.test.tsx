import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { BulkImportView } from "../src/features/ioc-imports/BulkImportView";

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

describe("M20 BulkImportView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<BulkImportView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to import or inspect bulk IOC batches/i)).toBeInTheDocument();
  });

  it("runs dry-run preview with CSRF and renders defanged rows non-clickably", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes("/ioc-imports/preview") && init?.method === "POST") {
        return Promise.resolve(
          mockJsonResponse({
            input_format: "txt",
            summary: {
              total_rows: 2,
              would_create: 1,
              would_merge: 0,
              duplicates: 0,
              invalid: 1,
            },
            rows: [
              {
                row_number: 1,
                raw_value: "https://bad.example.org/x",
                detected_ioc_type: "url",
                normalized_value: "https://bad.example.org/x",
                defanged_value: "hxxps://bad[.]example[.]org/x",
                item_status: "created",
                error_message: null,
              },
              {
                row_number: 2,
                raw_value: "dropper.exe",
                detected_ioc_type: null,
                normalized_value: null,
                defanged_value: null,
                item_status: "invalid",
                error_message: "Domain TLD '.exe' resembles a file extension.",
              },
            ],
          })
        );
      }
      return Promise.resolve(mockJsonResponse({ items: [], total: 0, limit: 25, offset: 0 }));
    });

    const { container } = render(
      <BulkImportView currentUser={ANALYST_USER} csrfToken="csrf-m20" />
    );

    fireEvent.change(screen.getByLabelText(/Source Name/i), { target: { value: "SOC TXT" } });
    fireEvent.change(screen.getByLabelText(/Payload Content/i), {
      target: { value: "https://bad.example.org/x\ndropper.exe" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Validate Preview" }));

    await waitFor(() => {
      expect(screen.getByText("hxxps://bad[.]example[.]org/x")).toBeInTheDocument();
    });
    expect(screen.getByText(/resembles a file extension/i)).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(0);

    const previewCall = fetchSpy.mock.calls.find(([u]) => String(u).includes("/ioc-imports/preview"));
    expect(previewCall).toBeDefined();
    const headers = (previewCall?.[1]?.headers ?? {}) as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-m20");
  });

  it("hides Run Bulk Import button for viewers", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      mockJsonResponse({ items: [], total: 0, limit: 25, offset: 0 })
    );

    render(<BulkImportView currentUser={VIEWER_USER} csrfToken="csrf-v" />);
    expect(screen.getByRole("button", { name: "Validate Preview" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run Bulk Import" })).not.toBeInTheDocument();
  });
});
