import { describe, expect, it } from "vitest";
import tokens from "../src/styles/tokens.json";

const REQUIRED_GROUPS = [
  "bg",
  "text",
  "severity",
  "confidence",
  "reliability",
  "entity",
  "status",
  "graph",
] as const;

describe("THREATNEX design tokens (tokens.json)", () => {
  it("contains non-empty values for all required groups", () => {
    for (const group of REQUIRED_GROUPS) {
      const bucket = tokens[group] as Record<string, string>;
      expect(bucket, `Missing token group: ${group}`).toBeDefined();
      const entries = Object.entries(bucket);
      expect(entries.length, `Empty token group: ${group}`).toBeGreaterThan(0);
      for (const [key, value] of entries) {
        expect(typeof value, `${group}.${key} should be string`).toBe("string");
        expect(value.trim().length, `${group}.${key} should be non-empty`).toBeGreaterThan(0);
      }
    }
  });

  it("defines clean status.monitoring token", () => {
    expect(tokens.status.monitoring).toMatch(/^#[0-9A-Fa-f]{6}$/);
  });
});
