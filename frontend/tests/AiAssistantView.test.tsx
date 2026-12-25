import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AiAssistantView } from "../src/features/ai-assistant/AiAssistantView";

const adminUser = {
  id: "u-admin",
  organization_id: "org-1",
  email: "admin@threatnex.local",
  display_name: "Admin",
  role: "admin" as const,
  is_active: true,
  last_login_at: null,
  created_at: "2026-12-19T00:00:00Z",
};

const viewerUser = { ...adminUser, id: "u-viewer", role: "viewer" as const };

const sampleProviders = [
  {
    id: "p-offline",
    provider_key: "offline_deterministic",
    display_name: "Offline Deterministic Assistant",
    execution_mode: "offline_local",
    base_url: null,
    default_model: "deterministic-rule-v1",
    auth_mode: "none",
    secret_env_var_name: null,
    secret_configured: true,
    is_enabled: true,
    is_default: true,
    timeout_seconds: 15,
    max_input_chars: 16000,
    max_output_tokens: 512,
    allow_confidential_tlp: true,
    privacy_notice: "Runs locally with zero network egress.",
    last_health_status: "healthy",
    last_health_checked_at: "2026-12-19T10:00:00Z",
    last_error_summary: null,
  },
  {
    id: "p-ext",
    provider_key: "external_openai_compatible",
    display_name: "External OpenAI-Compatible API",
    execution_mode: "external_api",
    base_url: "https://api.example.com",
    default_model: "gpt-4o-mini",
    auth_mode: "bearer_env",
    secret_env_var_name: "THREATNEX_EXTERNAL_AI_API_KEY",
    secret_configured: true,
    is_enabled: true,
    is_default: false,
    timeout_seconds: 25,
    max_input_chars: 8000,
    max_output_tokens: 512,
    allow_confidential_tlp: false,
    privacy_notice: "Sends prompt text outside local network after explicit consent.",
    last_health_status: "unknown",
    last_health_checked_at: null,
    last_error_summary: null,
  },
];

const sampleRun = {
  id: "run-1",
  task_type: "extract_iocs",
  provider_key: "offline_deterministic",
  execution_mode: "offline_local",
  model_used: "deterministic-rule-v1",
  source_entity_type: "none",
  source_entity_id: null,
  source_citations: [],
  input_classification: "tlp_amber",
  input_sha256: "a".repeat(64),
  input_preview: "Observed 198.51.100.42",
  input_char_count: 22,
  external_data_confirmed: false,
  status: "completed",
  output_text: "Extracted indicators (draft hypothesis).",
  structured_output: {
    mode: "offline_deterministic",
    extracted_iocs_defanged: { ipv4: ["198[.]51[.]100[.]42"] },
    cve_ids: ["CVE-2026-12345"],
    draft_attack_candidates: [
      { technique_id: "T1699", name: "Direct Prompt Injection", in_local_catalog: true },
    ],
  },
  epistemic_label: "hypothesis",
  is_ai_generated: true,
  review_status: "draft_unreviewed",
  review_notes: null,
  duration_ms: 12,
  error_message: null,
  created_at: "2026-12-19T12:00:00Z",
};

function okJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("M38-M39 AiAssistantView", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders safety banner, zero password inputs, defanged IOCs, and external consent retry", async () => {
    let runCallCount = 0;
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/api/v1/ai-assistant/providers") && method === "GET") {
        return okJson(sampleProviders);
      }
      if (url.includes("/api/v1/ai-assistant/runs") && method === "GET") {
        return okJson([sampleRun]);
      }
      if (url.includes("/api/v1/reports") && method === "GET") {
        return okJson({
          items: [
            {
              id: "rpt-1",
              report_number: "TNX-RPT-2026-0001",
              title: "Draft Assessment",
              workflow_status: "draft",
            },
          ],
        });
      }
      if (url.endsWith("/api/v1/ai-assistant/run") && method === "POST") {
        runCallCount += 1;
        const parsed = JSON.parse(String(init?.body ?? "{}")) as {
          confirm_external_data?: boolean;
        };
        if (!parsed.confirm_external_data) {
          return okJson(
            {
              detail: {
                code: "EXTERNAL_AI_CONSENT_REQUIRED",
                provider_key: "external_openai_compatible",
                destination_host: "api.example.com",
                input_classification: "tlp_amber",
                message: "Confirm external AI egress before sending text.",
              },
            },
            409
          );
        }
        return okJson({
          ...sampleRun,
          id: "run-2",
          provider_key: "external_openai_compatible",
          execution_mode: "external_api",
          external_data_confirmed: true,
        });
      }
      return okJson({});
    });

    const { container } = render(
      <AiAssistantView currentUser={adminUser} csrfToken="csrf-123" defaultTab="settings" />
    );

    expect(await screen.findByLabelText("AI safety notice")).toBeInTheDocument();
    expect(screen.getByText(/AI outputs are drafts and hypotheses/i)).toBeInTheDocument();
    expect(container.querySelectorAll('input[type="password"]').length).toBe(0);

    // Defanged IOC rendered strictly as non-clickable text (no malicious href anchor)
    const iocText = await screen.findByText("198[.]51[.]100[.]42");
    expect(iocText.closest("a")).toBeNull();

    // Trigger external consent 409 modal and confirm retry
    fireEvent.change(
      screen.getByPlaceholderText(/Paste threat advisory text, indicators, or context/i),
      { target: { value: "Analyze external advisory context." } }
    );
    fireEvent.click(screen.getByRole("button", { name: "Generate Draft" }));

    const consentDialog = await screen.findByLabelText("External AI Privacy Consent");
    expect(screen.getByText("External AI Data-Egress Consent")).toBeInTheDocument();
    const checkbox = consentDialog.querySelector('input[type="checkbox"]') as HTMLInputElement;
    expect(checkbox).not.toBeNull();
    fireEvent.click(checkbox);
    fireEvent.click(
      screen.getByRole("button", { name: /Confirm & Send External Draft Request/i })
    );

    await waitFor(() => {
      expect(runCallCount).toBe(2);
    });
    expect(fetchMock).toHaveBeenCalled();
  });

  it("hides mutation and provider configuration controls for viewer role", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/ai-assistant/providers")) return okJson(sampleProviders);
      if (url.includes("/api/v1/ai-assistant/runs")) return okJson([sampleRun]);
      if (url.includes("/api/v1/reports")) return okJson({ items: [] });
      return okJson({});
    });

    render(<AiAssistantView currentUser={viewerUser} csrfToken="csrf-123" defaultTab="settings" />);
    expect(await screen.findByLabelText("AI safety notice")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Generate Draft" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Send Draft Section to Report/i })).toBeNull();
  });
});
