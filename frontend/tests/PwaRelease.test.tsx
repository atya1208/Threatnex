import manifestRaw from "../public/manifest.webmanifest?raw";
import iconRaw from "../public/icons/threatnex-icon.svg?raw";
import swCode from "../public/sw.js?raw";
import { describe, expect, it } from "vitest";

describe("M45 PWA Release & Offline Safety", () => {
  it("provides a valid manifest.webmanifest referencing static SVG icon", () => {
    const manifest = JSON.parse(manifestRaw) as {
      name: string;
      short_name: string;
      start_url: string;
      display: string;
      background_color: string;
      theme_color: string;
      icons: Array<{ src: string; type: string }>;
    };
    expect(manifest.name).toBe("THREATNEX");
    expect(manifest.short_name).toBe("THREATNEX");
    expect(manifest.start_url).toBe("/");
    expect(manifest.display).toBe("standalone");
    expect(manifest.background_color).toBe("#0b1220");
    expect(manifest.theme_color).toBe("#0b1220");
    const srcs = manifest.icons.map((i) => i.src);
    expect(srcs).toContain("/icons/threatnex-192.png");
    expect(srcs).toContain("/icons/threatnex-512.png");
    expect(srcs).toContain("/icons/threatnex-icon.svg");
    expect(iconRaw).toContain("<svg");
    expect(iconRaw).toContain("THREATNEX");
  });

  it("enforces explicit network-only bypass for /api/ and non-GET requests in sw.js", () => {
    expect(swCode).toContain('url.pathname.startsWith("/api/")');
    expect(swCode).toContain('req.method !== "GET"');
    expect(swCode).toContain("threatnex-shell-v1");
  });

  it("keeps zero auth tokens in localStorage by default", () => {
    const keys = Object.keys(globalThis.localStorage);
    const suspicious = keys.filter((k) => /token|secret|password|jwt|session/i.test(k));
    expect(suspicious).toEqual([]);
  });
});
