import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuntimeHealthRegistryPanel } from "../src/features/ai-assistant/RuntimeHealthRegistryPanel";
import type { AuthUser } from "../src/features/auth/types";

const ANALYST: AuthUser = {
  id: "u-1",
  email: "analyst@threatnex.local",
  display_name: "Analyst",
  organization_id: "org-1",
  role: "analyst",
  is_active: true,
  last_login_at: null,
};

const VIEWER: AuthUser = { ...ANALYST, id: "u-2", role: "viewer" };

describe("RuntimeHealthRegistryPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("renders health badges, model table, registers a model, and toggles status", async () => {
    let models = [
      {
        id: "m-1",
        provider_type: "ollama_local",
        model_name: "llama3.2:3b",
        model_version: "3.2",
        license_name: "Llama-3.2",
        quantization: "Q4_K_M",
        is_local: true,
        enabled: true,
        notes: null,
        created_at: "2026-12-25T00:00:00Z",
        updated_at: "2026-12-25T00:00:00Z",
      },
    ];

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((url, init) => {
      const target = String(url);
      const method = init?.method ?? "GET";
      if (target.endsWith("/ai-assistant/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                provider: "offline_deterministic",
                reachable: true,
                available_models: ["offline_deterministic"],
                latency_ms: 1,
                fallback_ready: true,
                error: null,
              },
              {
                provider: "ollama_local",
                reachable: false,
                available_models: [],
                latency_ms: 2,
                fallback_ready: true,
                error: "offline",
              },
              {
                provider: "llamacpp_local",
                reachable: false,
                available_models: [],
                latency_ms: 2,
                fallback_ready: true,
                error: "offline",
              },
            ]),
            { status: 200 }
          )
        );
      }
      if (target.endsWith("/ai-assistant/models") && method === "GET") {
        return Promise.resolve(new Response(JSON.stringify(models), { status: 200 }));
      }
      if (target.endsWith("/ai-assistant/models") && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        models = [
          ...models,
          {
            id: "m-2",
            provider_type: String(body.provider_type),
            model_name: String(body.model_name),
            model_version: (body.model_version as string) ?? null,
            license_name: (body.license_name as string) ?? null,
            quantization: (body.quantization as string) ?? null,
            is_local: Boolean(body.is_local),
            enabled: true,
            notes: null,
            created_at: "2026-12-25T00:00:00Z",
            updated_at: "2026-12-25T00:00:00Z",
          },
        ];
        return Promise.resolve(new Response(JSON.stringify(models[1]), { status: 201 }));
      }
      if (target.includes("/ai-assistant/models/m-1") && method === "PATCH") {
        models = models.map((m) => (m.id === "m-1" ? { ...m, enabled: false } : m));
        return Promise.resolve(new Response(JSON.stringify(models[0]), { status: 200 }));
      }
      return Promise.resolve(new Response("{}", { status: 200 }));
    });

    render(<RuntimeHealthRegistryPanel currentUser={ANALYST} csrfToken="csrf-123" />);

    await waitFor(() => {
      expect(screen.getByText("Offline Deterministic")).toBeTruthy();
      expect(screen.getAllByText("Ollama Local").length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText("llama.cpp Local")).toBeTruthy();
      expect(screen.getByText("llama3.2:3b")).toBeTruthy();
    });

    // Toggle existing model
    fireEvent.click(screen.getByRole("button", { name: "Disable" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/ai-assistant/models/m-1"),
        expect.objectContaining({ method: "PATCH" })
      );
    });

    // Register new model
    fireEvent.click(screen.getByRole("button", { name: "Register Model" }));
    fireEvent.change(screen.getByPlaceholderText(/llama3\.2:3b/i), {
      target: { value: "qwen2.5-7b-instruct" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Model" }));

    await waitFor(() => {
      expect(screen.getByText("qwen2.5-7b-instruct")).toBeTruthy();
    });
  });

  it("hides mutation controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
      const target = String(url);
      if (target.endsWith("/ai-assistant/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                provider: "offline_deterministic",
                reachable: true,
                available_models: ["offline_deterministic"],
                latency_ms: 1,
                fallback_ready: true,
                error: null,
              },
            ]),
            { status: 200 }
          )
        );
      }
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    });

    render(<RuntimeHealthRegistryPanel currentUser={VIEWER} csrfToken={null} />);

    await waitFor(() => {
      expect(screen.getByText("Offline Deterministic")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "Register Model" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save Model" })).toBeNull();
  });
});
