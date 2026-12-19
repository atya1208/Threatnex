import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { ProcessingView } from "../src/features/processing/ProcessingView";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const ANALYST_USER: AuthUser = {
  id: "u-analyst",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

const VIEWER_USER: AuthUser = {
  id: "u-viewer",
  email: "viewer@threatnex.local",
  display_name: "Viewer",
  organization_id: "org-1",
  role: "viewer",
  is_active: true,
  last_login_at: null,
};

const SAMPLE_ITEMS_RESPONSE = {
  items: [
    {
      id: "item-1",
      organization_id: "org-1",
      scope: "org",
      source_name_snapshot: "CERT Research",
      canonical_url: "https://advisory.example.org/item-1",
      original_title: "Advisory: Malware Dropper",
      published_at: null,
      collected_at: "2026-12-19T10:00:00Z",
      content_hash: "a".repeat(64),
      epistemic_label: "source_claim",
      normalized_title: "Advisory: Malware Dropper",
      cleaned_text: "Observed C2 beacon.",
      normalized_fingerprint: "b".repeat(64),
      extracted_iocs: {
        ipv4: ["198.51.100.12"],
        domains: ["evil.example.org"],
        urls: ["https://evil.example.org/payload"],
        hashes: [],
        emails: ["actor@evil.example.org"],
      },
      cve_ids: ["CVE-2026-1234"],
      mitre_techniques: ["T1059.001"],
      word_count: 3,
      processing_status: "processed",
      processor_version: "m16.1",
      processed_at: "2026-12-19T10:00:01Z",
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
  status_counts: { processed: 1, pending: 0, failed: 0 },
};

const SAMPLE_RUNS_RESPONSE = {
  items: [
    {
      id: "run-1",
      organization_id: "org-1",
      triggered_by_user_id: "u-analyst",
      mode: "pending",
      status: "ok",
      items_scanned: 1,
      items_processed: 1,
      items_failed: 0,
      duration_ms: 12,
      error_message: null,
      started_at: "2026-12-19T10:00:00Z",
      finished_at: "2026-12-19T10:00:01Z",
    },
  ],
  total: 1,
  limit: 25,
  offset: 0,
};

describe("M16 ProcessingView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<ProcessingView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to inspect content processing status/i)).toBeInTheDocument();
  });

  it("renders provenance safely and defangs extracted IOCs without links", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/processing/runs")) {
        return Promise.resolve(mockJsonResponse(SAMPLE_RUNS_RESPONSE));
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_ITEMS_RESPONSE));
    });

    const { container } = render(
      <ProcessingView currentUser={ANALYST_USER} csrfToken="csrf-123" />
    );

    await waitFor(() => {
      expect(screen.getByText("Advisory: Malware Dropper")).toBeInTheDocument();
    });

    // Original provenance link is safe with rel="noopener noreferrer"
    const provenanceLink = screen.getByRole("link", { name: "Advisory: Malware Dropper" });
    expect(provenanceLink).toHaveAttribute("href", "https://advisory.example.org/item-1");
    expect(provenanceLink).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText(/Published: Not provided/i)).toBeInTheDocument();

    // Extracted IOCs are defanged and rendered as plain text (NO <a> tags)
    expect(screen.getByText("IPv4: 198[.]51[.]100[.]12")).toBeInTheDocument();
    expect(screen.getByText("Domain: evil[.]example[.]org")).toBeInTheDocument();
    expect(screen.getByText("URL: hxxps://evil[.]example[.]org/payload")).toBeInTheDocument();
    expect(screen.getByText("Email: actor[@]evil[.]example[.]org")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-1234")).toBeInTheDocument();
    expect(screen.getByText("T1059.001")).toBeInTheDocument();

    const links = Array.from(container.querySelectorAll("a"));
    expect(links).toHaveLength(1);
    expect(links[0]).toBe(provenanceLink);
    expect(screen.getByRole("button", { name: "Process Pending" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reprocess All" })).toBeInTheDocument();
  });

  it("hides batch processing buttons for viewers and runs dry-run preview with CSRF", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.includes("/processing/preview") && init?.method === "POST") {
        return Promise.resolve(
          mockJsonResponse({
            processor_version: "m16.1",
            normalized_title: "Sample",
            cleaned_text: "Cleaned sample text",
            word_count: 3,
            normalized_fingerprint: "f".repeat(64),
            extracted_iocs: {
              ipv4: [],
              domains: ["bad.example.org"],
              urls: ["https://bad.example.org/x"],
              hashes: [],
              emails: [],
            },
            cve_ids: ["CVE-2026-9999"],
            mitre_techniques: ["T1566"],
          })
        );
      }
      if (url.includes("/processing/runs")) {
        return Promise.resolve(mockJsonResponse(SAMPLE_RUNS_RESPONSE));
      }
      return Promise.resolve(mockJsonResponse(SAMPLE_ITEMS_RESPONSE));
    });

    render(<ProcessingView currentUser={VIEWER_USER} csrfToken="csrf-viewer" />);

    await waitFor(() => {
      expect(screen.getByText("Advisory: Malware Dropper")).toBeInTheDocument();
    });

    expect(screen.queryByRole("button", { name: "Process Pending" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reprocess All" })).not.toBeInTheDocument();

    const textarea = screen.getByLabelText(/Sample Text/i);
    fireEvent.change(textarea, {
      target: { value: "Observed hxxps://bad[.]example[.]org/x CVE-2026-9999 T1566" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run Dry-Run Preview" }));

    await waitFor(() => {
      expect(screen.getByText("CVE-2026-9999")).toBeInTheDocument();
    });
    expect(screen.getByText("T1566")).toBeInTheDocument();
    expect(screen.getByText("URL: hxxps://bad[.]example[.]org/x")).toBeInTheDocument();

    const previewCall = fetchSpy.mock.calls.find(([u]) => String(u).includes("/processing/preview"));
    expect(previewCall).toBeDefined();
    const headers = (previewCall?.[1]?.headers ?? {}) as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-viewer");
  });
});
