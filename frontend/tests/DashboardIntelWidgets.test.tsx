import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { AboutUsView } from "../src/features/about/AboutUsView";
import { IntelFilterBar } from "../src/features/dashboard/IntelFilterBar";
import { SwitchableChartCard } from "../src/features/dashboard/SwitchableChartCard";
import { TodayBriefCard } from "../src/features/dashboard/TodayBriefCard";

afterEach(() => {
  cleanup();
});

describe("Dashboard intel widgets & About THREATNEX overview", () => {
  it("switches Global/India filter tabs", () => {
    let selected = "all";
    const { rerender } = render(
      <IntelFilterBar
        value="all"
        onChange={(next) => {
          selected = next;
        }}
      />
    );
    fireEvent.click(screen.getByRole("tab", { name: "India" }));
    expect(selected).toBe("india");
    rerender(<IntelFilterBar value="watchlist" onChange={() => {}} />);
    expect(screen.getByRole("tab", { name: "Watchlist Matches" })).toHaveAttribute(
      "aria-selected",
      "true"
    );
  });

  it("renders Today's Intelligence Brief with non-clickable defanged IOCs", () => {
    render(
      <TodayBriefCard
        delta24h={14}
        indiaHighAlerts={3}
        watchlistHits={2}
        chips={[
          { kind: "ioc", label: "http://evil-example.test/login" },
          { kind: "advisory", label: "CERT-In CIAD-2026-001" },
        ]}
      />
    );
    expect(screen.getByText(/24h Delta: \+14/)).toBeInTheDocument();
    const chip = screen.getByTestId("brief-ioc-chip");
    expect(chip.textContent).toBe("hxxp://evil-example[.]test/login");
    expect(chip.closest("a")).toBeNull();
  });

  it("switches time window, scope, and chart type on SwitchableChartCard", () => {
    render(<SwitchableChartCard baseTotal={10} />);
    fireEvent.click(screen.getByRole("button", { name: "30d" }));
    fireEvent.click(screen.getByRole("button", { name: "India" }));
    fireEvent.click(screen.getByRole("button", { name: "Donut" }));
    const chart = screen.getByRole("img", { name: /donut chart for india over 30d/i });
    expect(chart).toHaveAttribute("data-chart-type", "donut");
  });

  it("renders the 5-part About THREATNEX overview section", () => {
    render(<AboutUsView />);
    expect(screen.getByText("1. What THREATNEX Is")).toBeInTheDocument();
    expect(screen.getByText("2. Core Capabilities")).toBeInTheDocument();
    expect(screen.getByText("3. Ingestion-to-Report Workflow")).toBeInTheDocument();
    expect(screen.getByText("4. More Than a Feed Reader")).toBeInTheDocument();
    expect(screen.getByText("5. Security, RBAC & Private AI")).toBeInTheDocument();
  });

  it("supports workbench sub-view rendering with reportId prop", async () => {
    const { WorkbenchView } = await import("../src/features/reports/WorkbenchView");
    render(<WorkbenchView initialSubView="report" reportId="TNX-RPT-42" />);
    expect(screen.getByText(/Report TNX-RPT-42/i)).toBeInTheDocument();
    const defanged = screen.getByTestId("defanged-ioc");
    expect(defanged.closest("a")).toBeNull();
  });
});
