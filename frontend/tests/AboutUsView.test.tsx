import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { AboutUsView } from "../src/features/about/AboutUsView";

afterEach(() => {
  cleanup();
});

describe("AboutUsView", () => {
  it("renders colorful 1–5 lifecycle nodes, supports click-lock persistence and Escape unpin, and collapses popovers", () => {
    render(<AboutUsView />);

    expect(screen.getByText("Threat Intelligence Lifecycle")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /circular Threat Intelligence Lifecycle/i })).toBeInTheDocument();
    expect(screen.getByText("CTI Loop")).toBeInTheDocument();
    expect(screen.getByText("Hover or Click Stage 1–5")).toBeInTheDocument();

    const stage1 = screen.getByRole("button", { name: /Stage 1 Tasking \(PIR \/ RFI\)/i });
    const stage2 = screen.getByRole("button", { name: /Stage 2 Collect \(M11–M17\)/i });
    expect(stage1).toBeInTheDocument();
    expect(stage2).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Stage 3 Analyze \(M19–M29\)/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Stage 4 Hunt & Share \(M30–M40\)/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Stage 5 AI Feedback \(M38–M39\)/i })).toBeInTheDocument();

    // Collapsed by default
    expect(screen.queryByText("Linux / Ubuntu")).not.toBeInTheDocument();
    expect(screen.queryByText(/Epistemic Separation/i)).not.toBeInTheDocument();

    // Click pins/locks the stage even after mouseLeave/blur
    fireEvent.click(stage2);
    expect(stage2.getAttribute("aria-pressed")).toBe("true");
    fireEvent.mouseLeave(stage2);
    fireEvent.blur(stage2);
    expect(screen.getAllByText(/Ingest threat feeds and CERT-In advisories/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Stage 2 · M11–M17 · Pinned/i)).toBeInTheDocument();

    // Escape unpins the locked stage
    fireEvent.keyDown(window, { key: "Escape" });
    expect(stage2.getAttribute("aria-pressed")).toBe("false");
    expect(screen.getByText("Hover or Click Stage 1–5")).toBeInTheDocument();

    // Click triggers open popovers and Escape closes them
    fireEvent.click(screen.getByRole("button", { name: /Supported Environments/i }));
    expect(screen.getByText("Linux / Ubuntu")).toBeInTheDocument();
    expect(screen.getByText("Mobile / iOS & Android")).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByText("Linux / Ubuntu")).not.toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Intelligence, Provenance & TLP Disclaimer/i })
    );
    expect(screen.getByText(/Epistemic Separation/i)).toBeInTheDocument();
    expect(screen.getByText(/Non-Attribution Guardrail/i)).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByText(/Epistemic Separation/i)).not.toBeInTheDocument();
  });

  it("switches to News & Media tab and filters categories cleanly", () => {
    render(<AboutUsView />);

    fireEvent.click(screen.getByRole("tab", { name: "News & Media" }));
    expect(screen.getByText("News & Media Hub")).toBeInTheDocument();
    expect(screen.getByText("CERT-In Advisories & Vulnerability Notes")).toBeInTheDocument();
    expect(screen.getByText("Darknet Diaries — Incident Case Studies")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Podcasts" }));
    expect(screen.getByText("Darknet Diaries — Incident Case Studies")).toBeInTheDocument();
    expect(screen.queryByText("CERT-In Advisories & Vulnerability Notes")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Videos" }));
    expect(screen.getByText("MITRE ATT&CK Training & Conference Talks")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Blogs" }));
    expect(screen.getByText("Krebs on Security")).toBeInTheDocument();

    const links = screen.getAllByRole("link", { name: /Open source/i });
    for (const link of links) {
      expect(link.getAttribute("rel")).toBe("noopener noreferrer");
      expect(link.getAttribute("target")).toBe("_blank");
    }
  });
});
