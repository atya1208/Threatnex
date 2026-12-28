import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { IntegrationsOverviewPanel } from "../src/features/enrichment/IntegrationsOverviewPanel";

afterEach(() => {
  cleanup();
});

describe("IntegrationsOverviewPanel", () => {
  it("renders 4 summary cards, 5 sections, and enforces viewer read-only drawer", () => {
    render(<IntegrationsOverviewPanel role="viewer" />);

    expect(screen.getByText("86400s")).toBeInTheDocument();
    expect(screen.getByText("Masked Only")).toBeInTheDocument();
    expect(screen.getByText("Feed Providers")).toBeInTheDocument();
    expect(screen.getByText("Enrichment Providers")).toBeInTheDocument();
    expect(screen.getByText("Webhooks")).toBeInTheDocument();
    expect(screen.getByText("STIX / TAXII")).toBeInTheDocument();
    expect(screen.getByText("AI / Local Models")).toBeInTheDocument();

    const inspectButtons = screen.getAllByRole("button", { name: "Inspect" });
    expect(inspectButtons).toHaveLength(5);
    fireEvent.click(inspectButtons[0]);

    expect(
      screen.getByRole("dialog", { name: "Feed Providers configuration drawer" })
    ).toBeInTheDocument();
    expect(screen.getByText(/Read-only \(viewer\)/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save Preview Settings" })).not.toBeInTheDocument();
  });

  it("allows admin to open configure drawer and save preview settings without secrets", () => {
    render(<IntegrationsOverviewPanel role="admin" />);
    fireEvent.click(screen.getAllByRole("button", { name: "Configure" })[1]);
    fireEvent.click(screen.getByRole("button", { name: "Save Preview Settings" }));
    expect(screen.getByRole("status")).toHaveTextContent(/no secrets stored/i);
  });

  it("exposes no clickable IOC links or plaintext secret inputs", () => {
    const { container } = render(<IntegrationsOverviewPanel role="admin" />);
    expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });
});
