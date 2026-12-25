import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { StixTaxiiView } from "../src/features/stix-taxii/StixTaxiiView";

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

describe("StixTaxiiView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders STIX import/export, TAXII connections with no password inputs, and runs import", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/stix-taxii/import") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            run_id: "run-1",
            bundle_id: "bundle--1",
            status: "ok",
            objects_total: 2,
            objects_imported: 1,
            objects_skipped: 1,
          }),
          { status: 200 }
        );
      }
      if (url.includes("/connections")) {
        return new Response(
          JSON.stringify([
            {
              id: "conn-1",
              name: "Partner TAXII",
              api_root_url: "https://taxii.example.org/api2",
              collection_id: "col-1",
              auth_mode: "bearer_env",
              secret_env_var_name: "TAXII_TOKEN",
              secret_configured: true,
              is_enabled: true,
              poll_interval_minutes: 60,
              last_added_after: null,
              last_status: "ok",
              last_polled_at: null,
              last_error_summary: null,
            },
          ]),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify([]), { status: 200 });
    });

    const { container } = render(<StixTaxiiView currentUser={adminUser} csrfToken="csrf-1" />);
    expect(await screen.findByText("Partner TAXII")).toBeInTheDocument();
    expect(screen.getByText("secret_configured")).toBeInTheDocument();
    expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);

    fireEvent.change(screen.getByLabelText(/STIX 2.1 Bundle JSON/i), {
      target: { value: '{"type":"bundle","objects":[]}' },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import STIX 2.1 Bundle" }));
    await waitFor(() =>
      expect(screen.getByText(/1 imported, 1 skipped/i)).toBeInTheDocument()
    );
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes("/stix-taxii/import"))).toBe(true);
  });

  it("hides export, import, and TAXII mutation controls for viewer role and shows TLP exclusion notice", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(JSON.stringify([]), { status: 200 });
    });
    render(<StixTaxiiView currentUser={viewerUser} csrfToken={null} />);
    await screen.findByText(/No TAXII 2.1 connections configured/i);
    expect(screen.getByText(/TLP:RED records and private\/inaccessible records are automatically excluded/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download STIX 2.1 JSON" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Import STIX 2.1 Bundle" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Add Connection" })).toBeNull();
  });

  it("defaults Include TLP:AMBER consent checkbox to unchecked for admins/analysts", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(JSON.stringify([]), { status: 200 });
    });
    render(<StixTaxiiView currentUser={adminUser} csrfToken="csrf-1" />);
    await screen.findByText(/No TAXII 2.1 connections configured/i);
    const amberToggle = screen.getByLabelText(/Include TLP:AMBER \(with consent\)/i) as HTMLInputElement;
    expect(amberToggle.checked).toBe(false);
  });
});
