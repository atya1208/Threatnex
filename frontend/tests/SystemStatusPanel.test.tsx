import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const LIVE_OK = {
  app: "THREATNEX",
  version: "0.2.2",
  environment: "test",
  status: "ok",
  timestamp_utc: "2026-12-17T18:00:00Z",
  request_id: "req-live-02",
};

describe("THREATNEX M02 System Status Panel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("displays Connected when backend and PostgreSQL are both healthy", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health/live")) {
        return Promise.resolve(mockJsonResponse(LIVE_OK));
      }
      return Promise.resolve(
        mockJsonResponse({
          app: "THREATNEX",
          version: "0.2.2",
          environment: "test",
          status: "ready",
          checks: { config: "ok", database: "connected" },
          database: {
            configured: true,
            status: "connected",
            latency_ms: 2.1,
            detail: "PostgreSQL connection verified.",
          },
          timestamp_utc: "2026-12-17T18:00:01Z",
          request_id: "req-ready-conn",
        })
      );
    });

    render(<App />);

    expect(screen.getByRole("heading", { name: "THREATNEX" })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Connected");
    });
    expect(screen.getByText("Connected (2.1 ms)")).toBeInTheDocument();
    expect(screen.getByText("0.2.2")).toBeInTheDocument();
    expect(screen.getByText("req-ready-conn")).toBeInTheDocument();
  });

  it("displays Database Not Configured when DATABASE_URL is unset", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health/live")) {
        return Promise.resolve(mockJsonResponse(LIVE_OK));
      }
      return Promise.resolve(
        mockJsonResponse({
          app: "THREATNEX",
          version: "0.2.2",
          environment: "test",
          status: "ready",
          checks: { config: "ok", database: "not_configured" },
          database: {
            configured: false,
            status: "not_configured",
            latency_ms: null,
            detail: "DATABASE_URL is not configured.",
          },
          timestamp_utc: "2026-12-17T18:00:02Z",
          request_id: "req-ready-unconf",
        })
      );
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Database Not Configured");
    });
    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toHaveTextContent(/^Connected$/);
  });

  it("displays Database Unavailable on HTTP 503 when PostgreSQL is down", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health/live")) {
        return Promise.resolve(mockJsonResponse(LIVE_OK));
      }
      return Promise.resolve(
        mockJsonResponse(
          {
            app: "THREATNEX",
            version: "0.2.2",
            environment: "test",
            status: "not_ready",
            checks: { config: "ok", database: "unavailable" },
            database: {
              configured: true,
              status: "unavailable",
              latency_ms: 14.5,
              detail: "Unable to connect to the configured PostgreSQL database.",
            },
            timestamp_utc: "2026-12-17T18:00:03Z",
            request_id: "req-ready-down",
          },
          503
        )
      );
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Database Unavailable");
    });
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("displays Degraded on unexpected readiness response", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/health/live")) {
        return Promise.resolve(mockJsonResponse(LIVE_OK));
      }
      return Promise.resolve(mockJsonResponse({ status: "error" }, 500));
    });

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Degraded");
    });
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("displays Backend Unreachable and supports manual Re-check Status", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValue(new TypeError("Failed to fetch"));

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Backend Unreachable");
    });
    expect(screen.getByRole("alert")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /re-check/i }));
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(4);
    });
  });
});
