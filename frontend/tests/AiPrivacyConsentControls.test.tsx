import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AiAssistantView } from "../src/features/ai-assistant/AiAssistantView";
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

function mockBaseFetch(options?: { localOnly?: boolean; redactions?: number }) {
  return vi.spyOn(globalThis, "fetch").mockImplementation((url) => {
    const target = String(url);
    if (target.endsWith("/ai-assistant/providers")) {
      return Promise.resolve(
        new Response(
          JSON.stringify([
            {
              id: "p-1",
              provider_key: "offline_deterministic",
              display_name: "Offline Deterministic Engine",
              execution_mode: "offline_local",
              base_url: null,
              default_model: "offline_deterministic",
              auth_mode: "none",
              secret_env_var_name: null,
              secret_configured: false,
              is_enabled: true,
              is_default: true,
              timeout_seconds: 10,
              max_input_chars: 16000,
              max_output_tokens: 512,
              allow_confidential_tlp: true,
              privacy_notice: "Local only",
              last_health_status: "healthy",
              last_health_checked_at: null,
              last_error_summary: null,
            },
            {
              id: "p-2",
              provider_key: "external_openai_compatible",
              display_name: "External HTTPS API",
              execution_mode: "external_api",
              base_url: "https://api.example.com",
              default_model: "gpt-4o-mini",
              auth_mode: "bearer_env",
              secret_env_var_name: "OPENAI_API_KEY",
              secret_configured: true,
              is_enabled: true,
              is_default: false,
              timeout_seconds: 25,
              max_input_chars: 8000,
              max_output_tokens: 512,
              allow_confidential_tlp: false,
              privacy_notice: "External egress",
              last_health_status: "healthy",
              last_health_checked_at: null,
              last_error_summary: null,
            },
          ]),
          { status: 200 }
        )
      );
    }
    if (target.endsWith("/ai-assistant/privacy-policy")) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            local_only_mode: Boolean(options?.localOnly),
            allow_amber_external: false,
            env_local_only_override: false,
            effective_local_only: Boolean(options?.localOnly),
            updated_at: "2026-12-25T00:00:00Z",
          }),
          { status: 200 }
        )
      );
    }
    if (target.includes("/ai-assistant/runs")) {
      return Promise.resolve(
        new Response(
          JSON.stringify(
            options?.redactions
              ? [
                  {
                    id: "r-1",
                    task_type: "summarize_intel",
                    provider_key: "offline_deterministic",
                    execution_mode: "offline_local",
                    model_used: "offline_deterministic",
                    source_entity_type: "none",
                    source_entity_id: null,
                    source_citations: [],
                    input_classification: "tlp_amber",
                    input_sha256: "abc",
                    input_preview: "[REDACTED_SECRET]",
                    input_char_count: 17,
                    external_data_confirmed: false,
                    status: "completed",
                    output_text: "Draft summary",
                    structured_output: {},
                    epistemic_label: "hypothesis",
                    is_ai_generated: true,
                    review_status: "draft_unreviewed",
                    review_notes: null,
                    duration_ms: 4,
                    prompt_version: "v1.2.2",
                    latency_ms: 4,
                    redaction_summary: {
                      total_redactions: options.redactions,
                      categories: { api_key: options.redactions },
                    },
                    error_message: null,
                    created_at: "2026-12-25T00:00:00Z",
                  },
                ]
              : []
          ),
          { status: 200 }
        )
      );
    }
    if (target.endsWith("/ai-assistant/health") || target.endsWith("/ai-assistant/models")) {
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    }
    return Promise.resolve(new Response(JSON.stringify({ items: [] }), { status: 200 }));
  });
}

describe("v1.2.2 AI Privacy & Consent Controls", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("keeps external consent unchecked by default and hard-locks on TLP:RED", async () => {
    mockBaseFetch({ redactions: 2 });
    render(<AiAssistantView currentUser={ANALYST} csrfToken="csrf-123" defaultTab="settings" />);

    await waitFor(() => {
      expect(screen.getByText("Privacy & Data Boundary:")).toBeTruthy();
      expect(screen.getByText("Redacted: 2")).toBeTruthy();
    });

    const providerSelect = screen.getByLabelText("Provider");
    fireEvent.change(providerSelect, { target: { value: "external_openai_compatible" } });

    const consentCheckbox = screen.getByLabelText(
      "Explicit per-request external AI consent"
    ) as HTMLInputElement;
    expect(consentCheckbox.checked).toBe(false);
    expect(consentCheckbox.disabled).toBe(false);

    // Selecting TLP:RED hard-locks the consent checkbox and displays lock badge
    const tlpSelect = screen.getByLabelText("TLP Classification");
    fireEvent.change(tlpSelect, { target: { value: "tlp_red" } });
    expect(consentCheckbox.checked).toBe(false);
    expect(consentCheckbox.disabled).toBe(true);
    expect(screen.getByText("External Egress Locked (TLP:RED)")).toBeTruthy();
  });

  it("shows Local-Only Mode badge and locks consent when policy active", async () => {
    mockBaseFetch({ localOnly: true });
    render(<AiAssistantView currentUser={ANALYST} csrfToken="csrf-123" defaultTab="settings" />);

    await waitFor(() => {
      expect(screen.getByText("Local-Only Mode")).toBeTruthy();
    });

    const consentCheckbox = screen.getByLabelText(
      "Explicit per-request external AI consent"
    ) as HTMLInputElement;
    expect(consentCheckbox.disabled).toBe(true);
  });

  it("keeps viewer read-only without policy toggle or workbench controls", async () => {
    mockBaseFetch();
    render(<AiAssistantView currentUser={VIEWER} csrfToken={null} defaultTab="settings" />);

    await waitFor(() => {
      expect(screen.getByText("Privacy & Data Boundary:")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: /Enable Local-Only/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /Generate Draft/i })).toBeNull();
  });
});
