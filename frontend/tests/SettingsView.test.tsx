import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthUser } from "../src/features/auth/types";
import { SettingsView } from "../src/features/settings/SettingsView";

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

describe("M10 SettingsView", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("prompts sign-in when unauthenticated", () => {
    render(<SettingsView currentUser={null} csrfToken={null} />);
    expect(screen.getByText(/Sign in to manage personal preferences/i)).toBeInTheDocument();
  });

  it("loads preferences and saves via CSRF-bearing PATCH", async () => {
    const onApplied = vi.fn();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "PATCH") {
        return Promise.resolve(
          mockJsonResponse({
            theme: "light",
            timezone: "Asia/Kolkata",
            density: "compact",
            auto_defang_iocs: true,
            ai_assistant_enabled: false,
            background_effect: "snow",
            reduced_motion_override: "reduce",
          })
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          theme: "dark",
          timezone: "UTC",
          density: "default",
          auto_defang_iocs: true,
          ai_assistant_enabled: false,
          background_effect: "none",
          reduced_motion_override: "system",
        })
      );
    });

    render(
      <SettingsView
        currentUser={ANALYST_USER}
        csrfToken="csrf-secret-123"
        onPreferencesApplied={onApplied}
      />
    );

    await waitFor(() => {
      expect(screen.getByDisplayValue("UTC")).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText("Theme"), { target: { value: "light" } });
    fireEvent.change(screen.getByLabelText("Density"), { target: { value: "compact" } });
    fireEvent.change(screen.getByLabelText("Timezone (IANA)"), {
      target: { value: "Asia/Kolkata" },
    });
    fireEvent.change(screen.getByLabelText("Background Effect"), {
      target: { value: "snow" },
    });
    fireEvent.change(screen.getByLabelText("Motion Preference"), {
      target: { value: "reduce" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Preferences" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Preferences saved.");
    });

    const patchCall = fetchMock.mock.calls.find((call) => call[1]?.method === "PATCH");
    expect(patchCall).toBeTruthy();
    const headers = patchCall?.[1]?.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("csrf-secret-123");
    expect(onApplied).toHaveBeenCalledWith({
      theme: "light",
      timezone: "Asia/Kolkata",
      density: "compact",
      auto_defang_iocs: true,
      ai_assistant_enabled: false,
      background_effect: "snow",
      reduced_motion_override: "reduce",
    });
  });

  it("shows error alert when save fails", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      if (init?.method === "PATCH") {
        return Promise.resolve(
          mockJsonResponse({ detail: "Invalid timezone identifier." }, 422)
        );
      }
      return Promise.resolve(
        mockJsonResponse({
          theme: "dark",
          timezone: "UTC",
          density: "default",
          auto_defang_iocs: true,
          ai_assistant_enabled: false,
          background_effect: "none",
          reduced_motion_override: "system",
        })
      );
    });

    render(<SettingsView currentUser={ANALYST_USER} csrfToken="csrf-abc" />);
    await waitFor(() => {
      expect(screen.getByDisplayValue("UTC")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Save Preferences" }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent("Invalid timezone identifier.");
    });
  });
});
