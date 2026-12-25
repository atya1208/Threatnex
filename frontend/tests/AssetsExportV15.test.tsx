import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AssetsView } from "../src/features/assets/AssetsView";

const analystUser = {
  id: "u-analyst",
  organization_id: "org-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  role: "analyst" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-25T00:00:00Z",
};

const viewerUser = { ...analystUser, id: "u-viewer", role: "viewer" as const };

describe("v1.5 AssetsView offline export button", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(JSON.stringify([]), { status: 200 });
    });
  });

  it("shows Export Offline CSV button for analyst", async () => {
    render(<AssetsView currentUser={analystUser} csrfToken="csrf-v15" />);
    expect(await screen.findByRole("button", { name: "Export Offline CSV" })).toBeInTheDocument();
  });

  it("hides Export Offline CSV button for viewer", async () => {
    render(<AssetsView currentUser={viewerUser} csrfToken={null} />);
    await screen.findByText(/No crown-jewel assets registered yet/i);
    expect(screen.queryByRole("button", { name: "Export Offline CSV" })).toBeNull();
  });
});
