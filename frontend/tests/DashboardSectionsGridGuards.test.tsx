import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { DashboardSectionsGrid } from "../src/features/dashboard/DashboardSectionsGrid";

const EXPECTED_SECTIONS = [
  "Key Judgments",
  "Top Threat Actors",
  "Top Malware Families",
  "Active Hunt Queue",
  "Recent Correlations",
  "Critical Vulnerabilities",
  "Recent Notifications",
  "Saved Analyst Tasks",
] as const;

describe("DashboardSectionsGrid Guards", () => {
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("renders all 8 read-only sections with zero mutation buttons or clickable links", () => {
    const { container } = render(<DashboardSectionsGrid />);

    for (const heading of EXPECTED_SECTIONS) {
      expect(screen.getByText(heading)).toBeInTheDocument();
    }

    // Strictly read-only empty cards: zero action buttons, zero external links, zero password inputs
    expect(container.querySelectorAll("a")).toHaveLength(0);
    expect(container.querySelectorAll("button")).toHaveLength(0);
    expect(container.querySelectorAll('input[type="password"]')).toHaveLength(0);
  });

  it("maintains token, defanging, and storage hygiene", () => {
    const { container } = render(<DashboardSectionsGrid />);
    const html = container.innerHTML;

    // Zero bg-slate-925 drift, zero :entity[...] tags, zero raw http(s):// indicator links
    expect(html).not.toContain("bg-slate-925");
    expect(html).not.toContain(":entity[");
    expect(html).not.toContain("http://");
    expect(html).not.toContain("https://");

    // Zero auth tokens written to localStorage
    expect(window.localStorage.length).toBe(0);
  });
});
