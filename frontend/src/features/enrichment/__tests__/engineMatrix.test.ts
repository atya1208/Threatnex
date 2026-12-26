import { describe, expect, it } from "vitest";
import {
  deriveProviderStatus,
  detectIocType,
  ENGINE_DEFINITIONS,
  getSupportedEngines,
  isHashType,
  normalizeIoc,
} from "../engineMatrix";

describe("engineMatrix", () => {
  it("normalizes and refangs analyst-pasted indicators", () => {
    expect(normalizeIoc("  hxxps://evil[.]example[.]com/path  ")).toBe(
      "https://evil.example.com/path"
    );
    expect(normalizeIoc("hxxp://1[.]2[.]3[.]4")).toBe("http://1.2.3.4");
    expect(normalizeIoc("alice[@]example[.]org")).toBe("alice@example.org");
    expect(normalizeIoc("evil[dot]example[dot]com")).toBe("evil.example.com");
  });

  it("detects canonical IOC types accurately", () => {
    expect(detectIocType("93.184.216.34")).toBe("ipv4");
    expect(detectIocType("93[.]184[.]216[.]34")).toBe("ipv4");
    expect(detectIocType("2001:db8::1")).toBe("ipv6");
    expect(detectIocType("example[.]com")).toBe("domain");
    expect(detectIocType("hxxps://example[.]com/login")).toBe("url");
    expect(detectIocType("alice[@]example[.]org")).toBe("email");
    expect(detectIocType("d41d8cd98f00b204e9800998ecf8427e")).toBe("hash_md5");
    expect(detectIocType("da39a3ee5e6b4b0d3255bfef95601890afd80709")).toBe("hash_sha1");
    expect(detectIocType("a".repeat(64))).toBe("hash_sha256");
    expect(isHashType("hash_sha256")).toBe(true);
    expect(isHashType("ipv4")).toBe(false);
    expect(detectIocType("not-an-ioc")).toBe("unknown");
  });

  it("filters supported engines strictly for IPv4 vs SHA256 hash", () => {
    const ipv4 = getSupportedEngines("93[.]184[.]216[.]34");
    const ipv4AllIds = [
      ...ipv4.engines.passive,
      ...ipv4.engines.configuredApis,
      ...ipv4.engines.externalPivots,
    ].map((e) => e.id);
    expect(ipv4.iocType).toBe("ipv4");
    expect(ipv4AllIds).toContain("virustotal");
    expect(ipv4AllIds).toContain("abuseipdb");
    expect(ipv4AllIds).toContain("shodan");
    expect(ipv4AllIds).toContain("reverse_dns");
    expect(ipv4AllIds).not.toContain("urlscan");
    expect(ipv4AllIds).not.toContain("malwarebazaar");
    expect(ipv4AllIds).not.toContain("tls_ct_crtsh");

    const hash = getSupportedEngines("a".repeat(64));
    const hashAllIds = [
      ...hash.engines.passive,
      ...hash.engines.configuredApis,
      ...hash.engines.externalPivots,
    ].map((e) => e.id);
    expect(hash.iocType).toBe("hash_sha256");
    expect(hashAllIds).toContain("virustotal");
    expect(hashAllIds).toContain("malwarebazaar");
    expect(hashAllIds).not.toContain("dns_doh");
    expect(hashAllIds).not.toContain("rdap");
    expect(hashAllIds).not.toContain("asn_geo_cymru");
    expect(hashAllIds).not.toContain("shodan");
    expect(hashAllIds).not.toContain("abuseipdb");
  });

  it("derives configured vs pivot_only vs disabled from a single source", () => {
    const rdapDef = ENGINE_DEFINITIONS.find((d) => d.id === "rdap")!;
    const shodanDef = ENGINE_DEFINITIONS.find((d) => d.id === "shodan")!;

    expect(deriveProviderStatus(rdapDef)).toBe("configured");
    expect(
      deriveProviderStatus(rdapDef, {
        id: "rdap",
        name: "RDAP",
        tier: "zero_key_active",
        enabled: false,
      })
    ).toBe("disabled");
    expect(
      deriveProviderStatus(shodanDef, {
        id: "shodan",
        name: "Shodan",
        tier: "free_key_community",
        enabled: true,
        configured: false,
      })
    ).toBe("pivot_only");
    expect(
      deriveProviderStatus(shodanDef, {
        id: "shodan",
        name: "Shodan",
        tier: "free_key_community",
        enabled: true,
        configured: true,
      })
    ).toBe("configured");
  });
});
