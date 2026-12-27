export interface FooterLink {
  label: string;
  href: string;
}

export const FOOTER_CONFIG = {
  brandName: "THREATNEX",
  version: "v2.0.1",
  taglineLeft: "THREATNEX · CYBER THREAT INTELLIGENCE WORKBENCH",
  taglineRight: "BUILT FOR ANALYSTS. DESIGNED FOR DEFENSE.",
  copyright: "© 2026 THREATNEX. All Rights Reserved.",
  bottomLinks: [
    { label: "Security Policy", href: "#/about" },
    { label: "Data Privacy", href: "#/settings" },
    { label: "Offline Mode", href: "#/system-status" },
  ] as FooterLink[],
  platformLinks: [
    { label: "Dashboard", href: "#/dashboard" },
    { label: "Feed Engine", href: "#/feeds" },
    { label: "Threat Hunting Room", href: "#/hunting-room" },
    { label: "Report Studio", href: "#/reports" },
    { label: "MITRE ATT&CK", href: "#/mitre" },
    { label: "AI Assistant", href: "#/ai-assistant" },
  ] as FooterLink[],
  architectureItems: [
    "Offline-First PWA",
    "PostgreSQL + FORCE RLS",
    "AES-256-GCM Vault",
    "FastAPI + React",
    "STIX / TAXII Ready",
  ],
  aboutText:
    "Self-hosted cyber threat intelligence workbench engineered for SOC teams, threat hunters, and CTI analysts. Unifies multi-source ingestion, deterministic enrichment, structured hunting, and grounded reporting.",
  creator: {
    name: "THREATNEX Maintainer",
    role: "CTI & Security Engineering",
    email: "contact@threatnex.local",
    github: "https://github.com/atya1208/Threatnex",
    linkedin: "https://linkedin.com",
  },
};
