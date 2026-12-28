import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ConfidenceBadge } from "../src/components/ui/ConfidenceBadge";
import { DataTable } from "../src/components/ui/DataTable";
import { EmptyState } from "../src/components/ui/EmptyState";
import { EntityPill } from "../src/components/ui/EntityPill";
import { FilterBar } from "../src/components/ui/FilterBar";
import { SectionTabs } from "../src/components/ui/SectionTabs";
import { StatusBadge } from "../src/components/ui/StatusBadge";

afterEach(() => {
  cleanup();
});

describe("Handoff UI primitives", () => {
  it("renders SectionTabs with accessible selection and FilterBar reset", () => {
    let active = "all";
    let search = "apt";
    render(
      <>
        <SectionTabs
          tabs={[
            { id: "all", label: "All", count: 4 },
            { id: "india", label: "India", count: 2 },
          ]}
          activeId={active}
          onChange={(next) => {
            active = next;
          }}
        />
        <FilterBar
          searchValue={search}
          onSearchChange={(val) => {
            search = val;
          }}
          onReset={() => {
            search = "";
          }}
        />
      </>
    );
    const indiaTab = screen.getByRole("tab", { name: "India (2)" });
    fireEvent.click(indiaTab);
    expect(active).toBe("india");
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(search).toBe("");
  });

  it("renders DataTable empty state and populated rows", () => {
    const { rerender } = render(
      <DataTable
        columns={[{ key: "name", header: "Name", render: (r: { id: string; name: string }) => r.name }]}
        rows={[]}
        emptyTitle="No advisories"
      />
    );
    expect(screen.getByText("No advisories")).toBeInTheDocument();

    rerender(
      <DataTable
        columns={[{ key: "name", header: "Name", render: (r: { id: string; name: string }) => r.name }]}
        rows={[{ id: "1", name: "CERT-In Alert" }]}
      />
    );
    expect(screen.getByText("CERT-In Alert")).toBeInTheDocument();
  });

  it("renders StatusBadge, ConfidenceBadge, EmptyState, and non-clickable defanged EntityPill", () => {
    render(
      <>
        <StatusBadge label="Active" tone="ok" />
        <ConfidenceBadge level="High" />
        <EmptyState title="Nothing queued" description="Promote an item to begin." />
        <EntityPill entityType="url" value="http://evil-example.test/c2" defang />
      </>
    );
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByTestId("confidence-badge-high")).toHaveTextContent("Confidence: High");
    expect(screen.getByText("Nothing queued")).toBeInTheDocument();
    const pill = screen.getByTestId("entity-pill");
    expect(pill).toHaveTextContent("hxxp://evil-example[.]test/c2");
    expect(pill.closest("a")).toBeNull();
  });
});
