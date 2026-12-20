import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CommandPalette } from "../src/components/ui/CommandPalette";

describe("P1 CommandPalette", () => {
  afterEach(() => {
    cleanup();
  });

  it("filters commands, selects on Enter, and closes on Escape", () => {
    const onVuln = vi.fn();
    const onSnow = vi.fn();
    const onClose = vi.fn();

    render(
      <CommandPalette
        open={true}
        onClose={onClose}
        commands={[
          {
            id: "vuln",
            label: "Vulnerabilities",
            subtitle: "CVE registry",
            group: "Analysis",
            onSelect: onVuln,
          },
          {
            id: "snow",
            label: "Enable Subtle Snow",
            subtitle: "Ambient canvas",
            group: "Action",
            onSelect: onSnow,
          },
        ]}
      />
    );

    const input = screen.getByLabelText("Search commands");
    fireEvent.change(input, { target: { value: "vuln" } });
    expect(screen.queryByText("Enable Subtle Snow")).not.toBeInTheDocument();
    expect(screen.getByText("Vulnerabilities")).toBeInTheDocument();

    fireEvent.keyDown(input, { key: "Enter" });
    expect(onVuln).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(input, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("renders nothing when closed", () => {
    const { container } = render(
      <CommandPalette open={false} commands={[]} onClose={vi.fn()} />
    );
    expect(container.firstChild).toBeNull();
  });
});
