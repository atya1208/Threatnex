import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";
import { SchemaInspectorPanel } from "../src/features/schema-inspector/SchemaInspectorPanel";

function mockJsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const SCHEMA_PAYLOAD = {
  app: "THREATNEX",
  version: "0.2.2",
  environment: "test",
  source: "declared_metadata",
  database_config: {
    configured: true,
    dialect: "postgresql+psycopg",
    masked_url: "postgresql+psycopg://***:***@db.example.invalid:5432/threatnex_test?sslmode=require",
    pool_size: 5,
    max_overflow: 5,
    pool_timeout_seconds: 10,
    pool_recycle_seconds: 1800,
    connect_timeout_seconds: 5,
  },
  migrations: {
    head_revision: "20261217_0001",
    total_revisions: 1,
    live_state: "not_verified_live",
    revisions: [
      {
        revision: "20261217_0001",
        down_revision: null,
        description: "initial foundation schema (organizations and users)",
        is_head: true,
      },
    ],
  },
  tables: [
    {
      name: "organizations",
      column_count: 2,
      columns: [
        {
          name: "id",
          type: "UUID",
          nullable: false,
          primary_key: true,
          server_default: "gen_random_uuid()",
          foreign_keys: [],
        },
        {
          name: "slug",
          type: "VARCHAR(120)",
          nullable: false,
          primary_key: false,
          server_default: null,
          foreign_keys: [],
        },
      ],
      constraints: [
        {
          name: "ck_organizations_slug_normalized",
          type: "CHECK",
          definition: "slug = lower(btrim(slug)) AND btrim(slug) <> ''",
        },
      ],
      indexes: [{ name: "ix_organizations_is_active", columns: ["is_active"], unique: false }],
    },
    {
      name: "users",
      column_count: 2,
      columns: [
        {
          name: "id",
          type: "UUID",
          nullable: false,
          primary_key: true,
          server_default: "gen_random_uuid()",
          foreign_keys: [],
        },
        {
          name: "email",
          type: "VARCHAR(320)",
          nullable: false,
          primary_key: false,
          server_default: null,
          foreign_keys: [],
        },
      ],
      constraints: [
        {
          name: "ck_users_email_normalized",
          type: "CHECK",
          definition: "email = lower(btrim(email)) AND btrim(email) <> ''",
        },
      ],
      indexes: [{ name: "ix_users_organization_id", columns: ["organization_id"], unique: false }],
    },
  ],
  timestamp_utc: "2026-12-19T04:15:00Z",
  request_id: "req-schema-test",
};

describe("THREATNEX M02 SchemaInspectorPanel & Theme Toggle", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    globalThis.localStorage?.clear();
    document.documentElement.removeAttribute("data-theme");
  });

  it("renders migration chain, masked URL, table tabs, and filter results", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJsonResponse(SCHEMA_PAYLOAD));

    render(<SchemaInspectorPanel />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Schema & Migration Inspector" })).toBeInTheDocument();
      expect(screen.getAllByText("20261217_0001").length).toBeGreaterThanOrEqual(1);
    });

    expect(screen.getByText("Live DB: Not Verified")).toBeInTheDocument();
    expect(screen.getByText(/postgresql\+psycopg:\/\/\*\*\*:\*\*\*@db\.example\.invalid/)).toBeInTheDocument();
    expect(screen.getByText("ck_organizations_slug_normalized")).toBeInTheDocument();

    // Switch to users table tab
    fireEvent.click(screen.getByRole("tab", { name: /users/i }));
    expect(screen.getByText("ck_users_email_normalized")).toBeInTheDocument();
    expect(screen.getByText("email")).toBeInTheDocument();

    // Filter across columns, constraints, and indexes
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "organization_id" } });
    expect(screen.getByText("ix_users_organization_id")).toBeInTheDocument();
    expect(screen.getByText(/No columns match/)).toBeInTheDocument();
  });

  it("shows honest unavailable alert when schema endpoint fails", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Network error"));

    render(<SchemaInspectorPanel />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Metadata Unavailable");
    });
  });

  it("toggles and persists Dark/Light theme in the header", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      if (String(input).endsWith("/auth/status")) {
        return Promise.resolve(
          mockJsonResponse({
            configured: false,
            bootstrapped: false,
            authenticated: false,
            user: null,
            csrf_token: null,
          })
        );
      }
      if (String(input).endsWith("/system/schema")) {
        return Promise.resolve(mockJsonResponse(SCHEMA_PAYLOAD));
      }
      return Promise.resolve(
        mockJsonResponse({
          app: "THREATNEX",
          version: "0.2.2",
          environment: "test",
          status: "ok",
          checks: { config: "ok", database: "not_configured" },
          timestamp_utc: "2026-12-19T04:15:00Z",
          request_id: "req-theme-1",
        })
      );
    });

    globalThis.localStorage.clear();
    globalThis.localStorage.setItem("threatnex-theme", "dark");
    document.documentElement.setAttribute("data-theme", "dark");
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /^System$/i }));
    fireEvent.click(await screen.findByRole("menuitem", { name: /Schema & Migrations/i }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Schema & Migration Inspector" })).toBeInTheDocument();
      expect(screen.getAllByText("20261217_0001").length).toBeGreaterThanOrEqual(1);
    });
    const toggleBtn = screen.getByRole("button", { name: /switch to light theme/i });
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");

    fireEvent.click(toggleBtn);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(globalThis.localStorage.getItem("threatnex-theme")).toBe("light");
  });
});
