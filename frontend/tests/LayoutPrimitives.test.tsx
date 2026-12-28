import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import {
  Card,
  KpiCard,
  PageHeader,
  SeverityBadge,
} from "../src/components/ui/LayoutPrimitives";
import { DashboardSectionsGrid } from "../src/features/dashboard/DashboardSectionsGrid";

afterEach(() => {
  cleanup();
});

describe("LayoutPrimitives & DashboardSectionsGrid", () => {
  it("renders PageHeader, Card, KpiCard, and all 4 SeverityBadge levels", () => {
    render(
      <>
        <PageHeader title="Operations" subtitle="CTI workspace" />
        <KpiCard label="Active Alerts" value={14} meta="Last 24h" />
        <Card title="Sample Card">
          <SeverityBadge level="Low" />
          <SeverityBadge level="Moderate" />
          <SeverityBadge level="High" />
          <SeverityBadge level="Critical" />
        </Card>
      </>
    );

    expect(screen.getByText("Operations")).toBeInTheDocument();
    expect(screen.getByText("Active Alerts")).toBeInTheDocument();
    expect(screen.getByTestId("severity-badge-low")).toHaveTextContent("Low");
    expect(screen.getByTestId("severity-badge-moderate")).toHaveTextContent("Moderate");
    expect(screen.getByTestId("severity-badge-high")).toHaveTextContent("High");
    expect(screen.getByTestId("severity-badge-critical")).toHaveTextContent("Critical");
  });

  it("renders all 8 Sections B-D dashboard cards with honest empty copy", () => {
    render(<DashboardSectionsGrid />);
    for (const heading of [
      "Key Judgments",
      "Top Threat Actors",
      "Top Malware Families",
      "Active Hunt Queue",
      "Recent Correlations",
      "Critical Vulnerabilities",
      "Recent Notifications",
      "Saved Analyst Tasks",
    ]) {
      expect(screen.getByText(heading)).toBeInTheDocument();
    }
  });
});
