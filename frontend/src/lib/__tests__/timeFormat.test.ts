import { describe, expect, it } from "vitest";
import { formatAnalystTimestamp, formatEventLabel } from "../timeFormat";

describe("timeFormat", () => {
  it("formats ISO timestamps in IST by default and UTC when requested", () => {
    const iso = "2026-12-26T10:05:00Z";
    expect(formatAnalystTimestamp(iso)).toBe("26 Dec 2026 · 15:35 IST");
    expect(formatAnalystTimestamp(iso, "IST")).toBe("26 Dec 2026 · 15:35 IST");
    expect(formatAnalystTimestamp(iso, "UTC")).toBe("26 Dec 2026 · 10:05 UTC");
  });

  it("never emits raw ISO strings and handles null/invalid inputs safely", () => {
    expect(formatAnalystTimestamp(null)).toBe("—");
    expect(formatAnalystTimestamp(undefined)).toBe("—");
    expect(formatAnalystTimestamp("")).toBe("—");
    expect(formatAnalystTimestamp("not-a-timestamp")).toBe("—");
  });

  it("maps hunt and audit enum codes to human-readable labels", () => {
    expect(formatEventLabel("case_cloned")).toBe("Case Cloned");
    expect(formatEventLabel("case_updated")).toBe("Case Updated");
    expect(formatEventLabel("status_changed")).toBe("Status Changed");
    expect(formatEventLabel("custom_artifact")).toBe("Custom Artifact");
    expect(formatEventLabel("analyst_note")).toBe("Analyst Note");
    expect(formatEventLabel("unexpected_event_code")).toBe("Unexpected Event Code");
    expect(formatEventLabel(null)).toBe("—");
  });
});
