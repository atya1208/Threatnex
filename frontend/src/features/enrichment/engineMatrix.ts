// src/features/enrichment/engineMatrix.ts

export type IocType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "hash_md5"
  | "hash_sha1"
  | "hash_sha256"
  | "email"
  | "unknown";

export type EngineCategory = "passive" | "api" | "pivot";

export type EngineStatus = "configured" | "pivot_only" | "disabled";

export type ProviderTier =
  | "zero_key_active"
  | "free_key_community"
  | "optional_stub";

export interface ProviderRegistryEntry {
  id: string;
  name: string;
  tier: ProviderTier;
  enabled: boolean;
  configured?: boolean;
  health?: string;
  envVar?: string | null;
  quota?: { used: number; limit: number };
}

export interface OsintEngineResult {
  engine: string;
  status: string; // e.g., "ok", "not_configured", "unsupported", "error"
  verdict?: string;
  matches?: number;
  summary?: string;
  pivotUrl?: string;
}

export interface EngineDefinition {
  id: string;
  label: string;
  shortLabel: string;
  category: EngineCategory;
  tier?: ProviderTier;
  supportedTypes: readonly IocType[];
  defaultChecked: boolean;
  /** Optional builder for one-click external pivot URLs when API key is missing. */
  buildPivotUrl?: (normalizedIoc: string, type: IocType) => string | null;
}

export interface ResolvedEngine extends EngineDefinition {
  status: EngineStatus;
  pivotUrl: string | null;
  registry?: ProviderRegistryEntry;
}

export interface SupportedEnginesResult {
  passive: ResolvedEngine[];
  configuredApis: ResolvedEngine[];
  externalPivots: ResolvedEngine[];
}

// ---------------------------------------------------------------------------
// 1. Defang Normalization & IOC Type Detection
// ---------------------------------------------------------------------------

export function normalizeIoc(raw: string): string {
  return raw
    .trim()
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\{\.\}/g, ".")
    .replace(/\[dot\]/gi, ".")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]/g, "@")
    .replace(/\[at\]/gi, "@");
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_RE =
  /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,7}:$|^(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}$|^(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}$|^(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}$|^(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}$|^[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}$/;
const MD5_RE = /^[a-fA-F0-9]{32}$/;
const SHA1_RE = /^[a-fA-F0-9]{40}$/;
const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export function detectIocType(raw: string): IocType {
  const value = normalizeIoc(raw);
  if (!value) return "unknown";

  if (SHA256_RE.test(value)) return "hash_sha256";
  if (SHA1_RE.test(value)) return "hash_sha1";
  if (MD5_RE.test(value)) return "hash_md5";

  if (/^https?:\/\//i.test(value)) {
    try {
      new URL(value);
      return "url";
    } catch {
      return "unknown";
    }
  }

  if (EMAIL_RE.test(value)) return "email";
  if (IPV4_RE.test(value)) return "ipv4";
  if (IPV6_RE.test(value)) return "ipv6";
  if (DOMAIN_RE.test(value)) return "domain";

  return "unknown";
}

export function isHashType(type: IocType): boolean {
  return type === "hash_md5" || type === "hash_sha1" || type === "hash_sha256";
}

// ---------------------------------------------------------------------------
// 2. Engine Definitions (Strict Analyst Matrix)
// ---------------------------------------------------------------------------

const enc = (s: string) => encodeURIComponent(s);

export const ENGINE_DEFINITIONS: readonly EngineDefinition[] = [
  // --- Free Zero-Key Passive (Auto-run) ---
  {
    id: "dns_doh",
    label: "DNS-over-HTTPS (dns.google)",
    shortLabel: "DoH DNS",
    category: "passive",
    tier: "zero_key_active",
    supportedTypes: ["domain", "url", "email"],
    defaultChecked: true,
  },
  {
    id: "reverse_dns",
    label: "Reverse DNS PTR (DoH)",
    shortLabel: "DoH PTR",
    category: "passive",
    tier: "zero_key_active",
    supportedTypes: ["ipv4", "ipv6"],
    defaultChecked: true,
  },
  {
    id: "rdap",
    label: "RDAP Registration (rdap.org)",
    shortLabel: "RDAP",
    category: "passive",
    tier: "zero_key_active",
    supportedTypes: ["ipv4", "ipv6", "domain", "url", "email"],
    defaultChecked: true,
  },
  {
    id: "asn_geo_cymru",
    label: "Team Cymru BGP/ASN",
    shortLabel: "Cymru ASN",
    category: "passive",
    tier: "zero_key_active",
    supportedTypes: ["ipv4", "ipv6"],
    defaultChecked: true,
  },
  {
    id: "tls_ct_crtsh",
    label: "Certificate Transparency (crt.sh)",
    shortLabel: "crt.sh",
    category: "passive",
    tier: "zero_key_active",
    supportedTypes: ["domain", "url", "email"],
    defaultChecked: true,
  },

  // --- Optional API / External OSINT Pivots ---
  {
    id: "virustotal",
    label: "VirusTotal",
    shortLabel: "VT",
    category: "api",
    supportedTypes: [
      "ipv4",
      "ipv6",
      "domain",
      "url",
      "hash_md5",
      "hash_sha1",
      "hash_sha256",
      "email",
    ],
    defaultChecked: false,
    buildPivotUrl: (ioc, type) => {
      if (type === "ipv4" || type === "ipv6") return `https://www.virustotal.com/gui/ip-address/${enc(ioc)}`;
      if (type === "domain") return `https://www.virustotal.com/gui/domain/${enc(ioc)}`;
      if (isHashType(type)) return `https://www.virustotal.com/gui/file/${enc(ioc)}`;
      if (type === "url") return `https://www.virustotal.com/gui/search/${enc(ioc)}`;
      if (type === "email") {
        const domain = ioc.split("@")[1];
        return domain ? `https://www.virustotal.com/gui/domain/${enc(domain)}` : null;
      }
      return null;
    },
  },
  {
    id: "abuseipdb",
    label: "AbuseIPDB",
    shortLabel: "AbuseIPDB",
    category: "api",
    supportedTypes: ["ipv4", "ipv6", "url"],
    defaultChecked: false,
    buildPivotUrl: (ioc, type) => {
      if (type === "ipv4" || type === "ipv6") return `https://www.abuseipdb.com/check/${enc(ioc)}`;
      return null;
    },
  },
  {
    id: "shodan",
    label: "Shodan",
    shortLabel: "Shodan",
    category: "api",
    supportedTypes: ["ipv4", "ipv6"],
    defaultChecked: false,
    buildPivotUrl: (ioc) => `https://www.shodan.io/host/${enc(ioc)}`,
  },
  {
    id: "otx",
    label: "AlienVault OTX",
    shortLabel: "OTX",
    category: "api",
    supportedTypes: [
      "ipv4",
      "ipv6",
      "domain",
      "url",
      "hash_md5",
      "hash_sha1",
      "hash_sha256",
      "email",
    ],
    defaultChecked: false,
    buildPivotUrl: (ioc, type) => {
      if (type === "ipv4" || type === "ipv6") return `https://otx.alienvault.com/indicator/ip/${enc(ioc)}`;
      if (type === "domain") return `https://otx.alienvault.com/indicator/domain/${enc(ioc)}`;
      if (isHashType(type)) return `https://otx.alienvault.com/indicator/file/${enc(ioc)}`;
      if (type === "url") return `https://otx.alienvault.com/indicator/url/${enc(ioc)}`;
      if (type === "email") {
        const domain = ioc.split("@")[1];
        return domain ? `https://otx.alienvault.com/indicator/domain/${enc(domain)}` : null;
      }
      return null;
    },
  },
  {
    id: "urlscan",
    label: "URLScan.io",
    shortLabel: "URLScan",
    category: "api",
    supportedTypes: ["domain", "url"],
    defaultChecked: false,
    buildPivotUrl: (ioc) => `https://urlscan.io/search/#${enc(ioc)}`,
  },
  {
    id: "malwarebazaar",
    label: "MalwareBazaar",
    shortLabel: "MalwareBazaar",
    category: "api",
    supportedTypes: ["hash_md5", "hash_sha1", "hash_sha256"],
    defaultChecked: false,
    buildPivotUrl: (ioc) => `https://bazaar.abuse.ch/browse.php?search=${enc(ioc)}`,
  },
  {
    id: "threatfox",
    label: "ThreatFox",
    shortLabel: "ThreatFox",
    category: "api",
    supportedTypes: [
      "ipv4",
      "ipv6",
      "domain",
      "hash_md5",
      "hash_sha1",
      "hash_sha256",
    ],
    defaultChecked: false,
    buildPivotUrl: (ioc) => `https://threatfox.abuse.ch/browse.php?search=ioc%3A${enc(ioc)}`,
  },
];

// ---------------------------------------------------------------------------
// 3. Single-Source Status Derivation
// ---------------------------------------------------------------------------

/**
 * Resolves a single authoritative UI status from backend registry + optional
 * live OSINT result so top pills, chips, and Providers & Keys never diverge.
 */
export function deriveProviderStatus(
  def: EngineDefinition,
  registry?: ProviderRegistryEntry,
  osintResult?: OsintEngineResult,
): EngineStatus {
  // Zero-key passive engines are active unless explicitly disabled in registry.
  if (def.tier === "zero_key_active" || def.category === "passive") {
    return registry && !registry.enabled ? "disabled" : "configured";
  }

  // If the backend OSINT endpoint explicitly reported not_configured, trust it.
  if (osintResult?.status === "not_configured") {
    return "pivot_only";
  }

  if (registry) {
    if (!registry.enabled) return def.buildPivotUrl ? "pivot_only" : "disabled";
    if (registry.configured === false) return "pivot_only";
    if (registry.configured === true && registry.enabled) return "configured";
  }

  if (osintResult?.status === "ok") {
    return "configured";
  }

  return def.buildPivotUrl ? "pivot_only" : "disabled";
}

// ---------------------------------------------------------------------------
// 4. Matrix Filter Entrypoint
// ---------------------------------------------------------------------------

export function getSupportedEngines(
  rawIoc: string,
  registryEntries: readonly ProviderRegistryEntry[] = [],
  osintResults: readonly OsintEngineResult[] = [],
): {
  normalizedIoc: string;
  iocType: IocType;
  engines: SupportedEnginesResult;
} {
  const normalizedIoc = normalizeIoc(rawIoc);
  const iocType = detectIocType(normalizedIoc);

  if (iocType === "unknown") {
    return {
      normalizedIoc,
      iocType,
      engines: { passive: [], configuredApis: [], externalPivots: [] },
    };
  }

  const registryMap = new Map(
    registryEntries.map((entry) => [entry.id.toLowerCase(), entry]),
  );
  const osintMap = new Map(
    osintResults.map((res) => [res.engine.toLowerCase(), res]),
  );

  const passive: ResolvedEngine[] = [];
  const configuredApis: ResolvedEngine[] = [];
  const externalPivots: ResolvedEngine[] = [];

  for (const def of ENGINE_DEFINITIONS) {
    if (!def.supportedTypes.includes(iocType)) continue;

    const registry = registryMap.get(def.id.toLowerCase());
    const osintResult = osintMap.get(def.id.toLowerCase());
    const status = deriveProviderStatus(def, registry, osintResult);
    const pivotUrl = def.buildPivotUrl
      ? def.buildPivotUrl(normalizedIoc, iocType)
      : null;

    const resolved: ResolvedEngine = {
      ...def,
      status,
      pivotUrl,
      registry,
    };

    if (def.category === "passive") {
      if (status !== "disabled") passive.push(resolved);
    } else if (status === "configured") {
      configuredApis.push(resolved);
    } else if (status === "pivot_only" && pivotUrl) {
      externalPivots.push(resolved);
    }
  }

  return {
    normalizedIoc,
    iocType,
    engines: { passive, configuredApis, externalPivots },
  };
}
