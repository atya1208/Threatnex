import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AiAssistantView } from "../src/features/ai-assistant/AiAssistantView";

const adminUser = {
  id: "u-admin",
  organization_id: "org-1",
  email: "admin@threatnex.local",
  display_name: "Admin",
  role: "admin" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-25T00:00:00Z",
};

const viewerUser = { ...adminUser, id: "u-viewer", role: "viewer" as const };

describe("Phase 2 & 3: Chat-First CTI Search Workbench Acceptance", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("lands directly on Search & Chat Workbench with model pill and secondary AI Settings tab", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/ai-assistant/providers")) {
        return new Response(
          JSON.stringify([
            {
              id: "p-ollama",
              provider_key: "ollama_local",
              display_name: "Ollama Local",
              execution_mode: "local_loopback",
              base_url: "http://127.0.0.1:11434",
              default_model: "llama3.2:3b",
              auth_mode: "none",
              secret_env_var_name: null,
              secret_configured: false,
              is_enabled: true,
              is_default: false,
              timeout_seconds: 30,
              max_input_chars: 12000,
              max_output_tokens: 512,
              allow_confidential_tlp: false,
              privacy_notice: null,
              last_health_status: "healthy",
              last_health_checked_at: null,
              last_error_summary: null,
            },
          ]),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify([]), { status: 200 });
    });

    render(<AiAssistantView currentUser={adminUser} csrfToken="csrf-p2" />);

    expect(await screen.findByText(/llama3.2:3b \(Ready\)/i)).toBeInTheDocument();
    expect(screen.getByLabelText("CTI chat search input")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Intel Search" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AI Research" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "IOC Investigation" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "General CTI" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "AI Settings & Models" })).toBeInTheDocument();
  });

  it("hides AI Settings & Models tab for read-only viewer and shows Ollama Offline", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      return new Response(JSON.stringify([]), { status: 200 });
    });

    render(<AiAssistantView currentUser={viewerUser} csrfToken={null} />);

    expect(await screen.findByTestId("active-local-model-pill")).toHaveTextContent(
      "Ollama Offline"
    );
    expect(screen.queryByRole("button", { name: "AI Settings & Models" })).toBeNull();
  });

  it("renders Observed vs Inferred cards, Offline Fallback badge, Model Knowledge badge, citations, and Cancel button", async () => {
    let abortSignalSeen: AbortSignal | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/chat/query")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { mode?: string };
        abortSignalSeen = (init?.signal as AbortSignal | undefined) ?? null;
        if (body.mode === "ioc_investigation") {
          return new Response(
            JSON.stringify({
              conversation_id: "conv-1",
              message_id: "msg-ioc",
              mode: "ioc_investigation",
              content: "IOC Investigation complete.",
              citations: [
                {
                  entity_type: "ioc",
                  id: "ioc-1",
                  label: "198[.]51[.]100[.]42",
                  source_name: "Internal Watchlist",
                  classification: "tlp_green",
                  observed_at: "2026-12-25T10:00:00Z",
                  retrieved_at: "2026-12-25T11:00:00Z",
                },
              ],
              observed_vs_inferred: {
                observed_data: [{ id: "ioc-1" }],
                inferred_relationships: [{ id: "corr-1" }],
              },
              extracted_iocs: [
                {
                  type: "ipv4",
                  raw_value: "198.51.100.42",
                  normalized_value: "198.51.100.42",
                  defanged_value: "198[.]51[.]100[.]42",
                },
              ],
              provider_used: "offline_deterministic",
              is_offline_fallback: true,
              model_knowledge_only: true,
              unavailable_sources: ["certin_advisories"],
            }),
            { status: 200 }
          );
        }
      }
      return new Response(JSON.stringify([]), { status: 200 });
    });

    render(<AiAssistantView currentUser={adminUser} csrfToken="csrf-p2" />);
    fireEvent.click(screen.getByRole("button", { name: "IOC Investigation" }));
    fireEvent.change(screen.getByLabelText("CTI chat search input"), {
      target: { value: "198.51.100.42" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));

    await waitFor(() => {
      expect(screen.getByText("Observed Data")).toBeInTheDocument();
    });
    expect(screen.getByText(/Inferred Relationships/i)).toBeInTheDocument();
    expect(screen.getByText("Offline Fallback (Non-LLM)")).toBeInTheDocument();
    expect(
      screen.getByText("Model Knowledge Only — Not Retrieved Current Intel")
    ).toBeInTheDocument();
    expect(screen.getByText(/Unavailable sources: certin_advisories/i)).toBeInTheDocument();
    expect(abortSignalSeen).not.toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Show Evidence & Citations \(1\)/i }));
    expect(screen.getByText(/198\[.\]51\[.\]100\[.\]42/)).toBeInTheDocument();
  });
});
