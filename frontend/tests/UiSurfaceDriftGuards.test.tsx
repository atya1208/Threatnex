import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ConfidenceBadge } from "../src/components/ui/ConfidenceBadge";
import { DataTable } from "../src/components/ui/DataTable";
import { EmptyState } from "../src/components/ui/EmptyState";
import { EntityPill } from "../src/components/ui/EntityPill";
import { FilterBar } from "../src/components/ui/FilterBar";
import {
  Card,
  KpiCard,
  PageHeader,
  SeverityBadge,
} from "../src/components/ui/LayoutPrimitives";
import { SectionTabs } from "../src/components/ui/SectionTabs";
import { StatusBadge } from "../src/components/ui/StatusBadge";
import { DashboardSectionsGrid } from "../src/features/dashboard/DashboardSectionsGrid";
import { IntelFilterBar } from "../src/features/dashboard/IntelFilterBar";
import { SwitchableChartCard } from "../src/features/dashboard/SwitchableChartCard";
import { TodayBriefCard } from "../src/features/dashboard/TodayBriefCard";
import { IntegrationsOverviewPanel } from "../src/features/enrichment/IntegrationsOverviewPanel";
import { WorkbenchView } from "../src/features/reports/WorkbenchView";

function assertCleanSurface(container: HTMLElement) {
  expect(container.outerHTML).not.toContain("bg-slate-925");
  expect(container.innerHTML).not.toContain("bg-slate-925");
  expect(container.innerHTML).not.toContain(":entity[");
  expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);
  expect(window.localStorage.length).toBe(0);
}

describe("UI Surface Drift & Defanging Guards", () => {
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("enforces clean tokens, zero drift, and non-clickable defanged IOCs across primitives", () => {
    const { container } = render(
      <>
        <PageHeader title="Audit" subtitle="Clean surface" />
        <KpiCard label="Total" value={42} />
        <Card title="Badges">
          <SeverityBadge level="High" />
          <ConfidenceBadge level="High" />
          <StatusBadge label="Active" tone="ok" />
        </Card>
        <SectionTabs
          tabs={[
            { id: "all", label: "All" },
            { id: "india", label: "India" },
          ]}
          activeId="all"
          onChange={() => {}}
        />
        <FilterBar searchValue="" onSearchChange={() => {}} onReset={() => {}} />
        <DataTable
          columns={[
            {
              key: "ioc",
              header: "IOC",
              render: (r: { id: string; ioc: string }) => (
                <EntityPill entityType="url" value={r.ioc} defang />
              ),
            },
          ]}
          rows={[{ id: "1", ioc: "http://evil-example.test/c2" }]}
        />
        <EmptyState title="Empty" description="No items." />
      </>
    );

    assertCleanSurface(container);
    const pill = screen.getByTestId("entity-pill");
    expect(pill).toHaveTextContent("hxxp://evil-example[.]test/c2");
    expect(pill.closest("a")).toBeNull();
    expect(container.innerHTML).not.toContain("http://evil-example");
  });

  it("enforces zero drift and non-clickable IOCs across dashboard, integrations, and workbench", () => {
    const { container } = render(
      <>
        <IntelFilterBar value="all" onChange={() => {}} />
        <TodayBriefCard
          delta24h={5}
          indiaHighAlerts={1}
          watchlistHits={2}
          chips={[{ kind: "ioc", label: "https://phish-example.test/login" }]}
        />
        <SwitchableChartCard baseTotal={10} />
        <DashboardSectionsGrid />
        <IntegrationsOverviewPanel role="viewer" />
        <WorkbenchView initialSubView="new" />
      </>
    );

    assertCleanSurface(container);
    expect(screen.getByTestId("brief-ioc-chip").closest("a")).toBeNull();
    expect(screen.getByTestId("defanged-ioc").closest("a")).toBeNull();
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });
});
