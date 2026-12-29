import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DashboardView } from "../src/features/dashboard/DashboardView";
import type { AuthUser } from "../src/features/auth/types";

const mockUser: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Atyanand Singh",
  role: "admin",
  organization_id: "org-1",
  is_active: true,
  last_login_at: "2026-12-30T00:00:00Z",
};

describe("DashboardView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          kpis: {
            total_sources: 92,
            enabled_sources: 88,
            total_intel_items: 158,
            total_iocs: 12,
            critical_high_certin_advisories: 4,
            open_tasks: 3,
            total_correlations: 7,
          },
        }),
      })
    );
  });

  it("renders operational KPIs, telemetry, alerts, and owner info", async () => {
    const onNavigate = vi.fn();
    render(<DashboardView currentUser={mockUser} onNavigate={onNavigate} />);

    expect(screen.getByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
    expect(screen.getByText("Registered Sources")).toBeInTheDocument();
    expect(screen.getByText("Ingested Intelligence")).toBeInTheDocument();
    expect(screen.getByText("India & Global Threat Telemetry")).toBeInTheDocument();
    expect(screen.getByText("High-Priority Intelligence Alerts")).toBeInTheDocument();
    expect(screen.getByText("Atyanand Singh")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Threat Hunting Room" }));
    expect(onNavigate).toHaveBeenCalledWith("hunting-room");
  });

  it("cycles geo scope filter cleanly", () => {
    render(<DashboardView currentUser={mockUser} />);
    const scopeBtn = screen.getByRole("button", { name: "India + Global" });
    fireEvent.click(scopeBtn);
    expect(screen.getByRole("button", { name: "India Focus" })).toBeInTheDocument();
  });
});
