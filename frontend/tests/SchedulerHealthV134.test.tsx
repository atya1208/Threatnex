import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { SourcesView } from "../src/features/sources/SourcesView";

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

describe("v1.3.4 Scheduler Health & Backoff UI", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders scheduler health strip and Backing off badge with failure count and next retry", async () => {
    const nextRetry = "2026-12-25T13:30:00+00:00";
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/sources/scheduler-health")) {
        return Promise.resolve(
          mockJsonResponse({
            total_active_sources: 4,
            backing_off_count: 1,
            max_consecutive_failures: 3,
            next_earliest_retry_at: nextRetry,
          })
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          items: [
            {
              id: "src-backoff",
              organization_id: "org-1",
              scope: "org",
              name: "Flaky Threat Feed",
              url: "https://example.org/flaky.xml",
              source_type: "rss",
              category: "ioc_feed",
              region: "india",
              is_enabled: true,
              poll_interval_minutes: 60,
              reliability_tier: "C_fairly_reliable",
              reliability_notes: null,
              last_fetched_at: "2026-12-25T12:00:00+00:00",
              last_status: "error",
              last_error: "HTTP 503 [REDACTED]",
              consecutive_failures: 3,
              next_retry_at: nextRetry,
              is_backing_off: true,
              created_by_user_id: "u-analyst",
              created_at: "2026-12-25T10:00:00+00:00",
              updated_at: "2026-12-25T12:00:00+00:00",
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        })
      );
    });

    render(<SourcesView currentUser={ANALYST_USER} csrfToken="csrf-1" />);

    await waitFor(() => {
      expect(screen.getByTestId("scheduler-health-strip")).toBeInTheDocument();
    });

    const strip = screen.getByTestId("scheduler-health-strip");
    expect(strip).toHaveTextContent("Active sources: 4");
    expect(strip).toHaveTextContent("Backing off: 1");
    expect(strip).toHaveTextContent("Max failures: 3");
    expect(strip).toHaveTextContent(nextRetry);

    const badge = screen.getByTestId("backoff-badge-src-backoff");
    expect(badge).toHaveTextContent("Backing off (3)");
    expect(screen.getAllByText(`Next retry: ${nextRetry}`)).toHaveLength(2);
  });
});
