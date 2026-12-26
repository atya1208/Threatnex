import { describe, expect, it } from "vitest";
import { formatTimestamp, isTimestampInDateRange } from "../src/lib/dateTime";

describe("dateTime.ts — invalid & missing timestamps", () => {
  it("returns fallback without throwing for null, undefined, empty, or garbage strings", () => {
    expect(formatTimestamp(null, "IST", { fallback: "N/A" })).toBe("N/A");
    expect(formatTimestamp(undefined, "UTC", { fallback: "—" })).toBe("—");
    expect(formatTimestamp("", "IST", { fallback: "N/A" })).toBe("N/A");
    expect(formatTimestamp("   ", "UTC", { fallback: "N/A" })).toBe("N/A");
    expect(formatTimestamp("not-a-timestamp", "IST", { fallback: "Invalid" })).toBe("Invalid");
    expect(formatTimestamp("2026-13-45T99:99:99Z", "UTC", { fallback: "Invalid" })).toBe("Invalid");
  });

  it("treats invalid timestamps as out-of-range in date filters", () => {
    expect(isTimestampInDateRange(null, "2026-12-24", "2026-12-26")).toBe(false);
    expect(isTimestampInDateRange(undefined, "2026-12-24", "2026-12-26")).toBe(false);
    expect(isTimestampInDateRange("invalid-date", "2026-12-24", "2026-12-26")).toBe(false);
  });
});

describe("dateTime.ts — UTC midnight boundaries & IST (+05:30) transitions", () => {
  it("shifts UTC midnight across the IST day boundary (+05:30)", () => {
    const utcMidnight = "2026-12-26T00:00:00Z";
    const istView = formatTimestamp(utcMidnight, "IST", { compact: false });
    const utcView = formatTimestamp(utcMidnight, "UTC", { compact: false });

    expect(utcView).toContain("2026");
    expect(utcView).toContain("00:00 UTC");
    expect(istView).toContain("05:30 IST");
    expect(istView).not.toEqual(utcView);
  });

  it("captures the exact IST date rollover before UTC midnight (18:30 UTC -> 00:00 IST next day)", () => {
    const beforeUtcMidnight = "2026-12-25T18:30:00Z";
    const istRollover = formatTimestamp(beforeUtcMidnight, "IST", { compact: false });
    const utcStillPrevDay = formatTimestamp(beforeUtcMidnight, "UTC", { compact: false });

    expect(utcStillPrevDay).toContain("25");
    expect(utcStillPrevDay).toContain("18:30 UTC");
    expect(istRollover).toContain("26");
    expect(istRollover).toContain("00:00 IST");
  });

  it("handles sub-hour offset consistency across compact and full modes", () => {
    const sample = "2026-12-26T09:51:00Z"; // 15:21 IST
    const fullIst = formatTimestamp(sample, "IST", { compact: false });
    const compactIst = formatTimestamp(sample, "IST", { compact: true });

    expect(fullIst).toContain("15:21 IST");
    expect(compactIst).toContain("IST");
  });
});

describe("dateTime.ts — calendar date range filtering", () => {
  const ts = "2026-12-25T18:30:00Z"; // Dec 25 UTC, Dec 26 IST

  it("includes timestamps on inclusive from/to boundaries", () => {
    expect(isTimestampInDateRange(ts, "2026-12-25", "2026-12-25")).toBe(true);
    expect(isTimestampInDateRange(ts, "2026-12-25", "2026-12-26")).toBe(true);
  });

  it("excludes timestamps outside the requested window and supports open-ended bounds", () => {
    expect(isTimestampInDateRange(ts, "2026-12-26", "2026-12-27")).toBe(false);
    expect(isTimestampInDateRange(ts, "2026-12-20", "")).toBe(true);
    expect(isTimestampInDateRange(ts, "", "2026-12-25")).toBe(true);
    expect(isTimestampInDateRange(ts, "", "")).toBe(true);
  });
});
