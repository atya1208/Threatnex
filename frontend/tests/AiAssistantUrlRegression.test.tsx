import { render, waitFor } from "@testing-library/react";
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
  created_at: "2026-12-25T00:00:00Z",
};

describe("Phase 0: AI Assistant API URL regression", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("never emits duplicate /api/v1/api/v1 paths when loading AI Assistant", async () => {
    const calledUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      calledUrls.push(String(input));
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(<AiAssistantView currentUser={adminUser} csrfToken="csrf-p0" />);

    await waitFor(() => {
      expect(calledUrls.length).toBeGreaterThanOrEqual(3);
    });

    for (const url of calledUrls) {
      expect(url).not.toContain("/api/v1/api/v1");
    }
    expect(calledUrls.some((u) => u.endsWith("/api/v1/ai-assistant/providers"))).toBe(true);
    expect(calledUrls.some((u) => u.includes("/api/v1/ai-assistant/runs"))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith("/api/v1/ai-assistant/privacy-policy"))).toBe(true);
  });
});
