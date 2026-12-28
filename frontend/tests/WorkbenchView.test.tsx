import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { WorkbenchView } from "../src/features/reports/WorkbenchView";

describe("WorkbenchView", () => {
  it("renders report types, starter templates, defanged IOCs, and export actions", () => {
    render(<WorkbenchView initialSubView="library" />);

    expect(screen.getByText("Daily Threat Brief")).toBeInTheDocument();
    expect(screen.getByText("India Regulatory & Advisory Report")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Templates" }));
    expect(screen.getByText("India Advisory Digest")).toBeInTheDocument();
    expect(screen.getByText("Vulnerability Watch Report")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "New Draft" }));
    const defanged = screen.getByTestId("defanged-ioc");
    expect(defanged.textContent).toBe("hxxp://portal-verify[.]example/login");
    expect(defanged.closest("a")).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Exports" }));
    fireEvent.click(screen.getByRole("button", { name: "Export DOCX" }));
    expect(screen.getByRole("status")).toHaveTextContent(/Prepared DOCX export/i);
  });
});
