from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class SourceSpec:
    tier: int
    region: str
    name: str
    url: str
    connector_mode: str  # rss | json_api | html_parser | manual_watch
    auth_mode: str       # none | api_key_env | portal_session
    badge_tone: str      # crimson | amber | cyan | violet | emerald | slate


TIER_SOURCES: tuple[SourceSpec, ...] = (
    # Tier 1: Indian Gov / Regulators
    SourceSpec(1, "india", "CERT-In", "https://www.cert-in.org.in/", "html_parser", "none", "crimson"),
    SourceSpec(1, "india", "NCIIPC", "https://nciipc.gov.in/", "manual_watch", "none", "crimson"),
    SourceSpec(1, "india", "MeitY", "https://www.meity.gov.in/", "html_parser", "none", "amber"),
    SourceSpec(1, "india", "Reserve Bank of India (RBI)", "https://www.rbi.org.in/", "rss", "none", "amber"),
    SourceSpec(1, "india", "SEBI", "https://www.sebi.gov.in/", "rss", "none", "amber"),
    SourceSpec(1, "india", "IRDAI", "https://irdai.gov.in/", "manual_watch", "none", "amber"),
    SourceSpec(1, "india", "Department of Telecommunications (DoT)", "https://dot.gov.in/", "manual_watch", "none", "amber"),
    SourceSpec(1, "india", "TRAI", "https://www.trai.gov.in/", "manual_watch", "none", "amber"),
    SourceSpec(1, "india", "NPCI", "https://www.npci.org.in/", "manual_watch", "none", "amber"),
    SourceSpec(1, "india", "NSE", "https://www.nseindia.com/", "manual_watch", "portal_session", "amber"),
    SourceSpec(1, "india", "BSE", "https://www.bseindia.com/", "manual_watch", "portal_session", "amber"),
    # Tier 1: Global Advisory Authorities
    SourceSpec(1, "global", "CISA Alerts & Advisories", "https://www.cisa.gov/news-events/cybersecurity-advisories", "rss", "none", "crimson"),
    SourceSpec(1, "global", "CISA Known Exploited Vulnerabilities (KEV)", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "json_api", "none", "crimson"),
    SourceSpec(1, "global", "NIST NVD", "https://nvd.nist.gov/", "json_api", "api_key_env", "crimson"),
    SourceSpec(1, "global", "MITRE CVE", "https://www.cve.org/", "json_api", "none", "violet"),
    SourceSpec(1, "global", "ENISA", "https://www.enisa.europa.eu/", "rss", "none", "cyan"),
    SourceSpec(1, "global", "UK NCSC", "https://www.ncsc.gov.uk/", "rss", "none", "cyan"),
    SourceSpec(1, "global", "Singapore CSA", "https://www.csa.gov.sg/", "html_parser", "none", "cyan"),
    SourceSpec(1, "global", "Australia ACSC", "https://www.cyber.gov.au/", "rss", "none", "cyan"),
    SourceSpec(1, "global", "JPCERT/CC", "https://www.jpcert.or.jp/english/", "rss", "none", "cyan"),
    # Tier 2: Vendor Advisories
    SourceSpec(2, "global", "Microsoft Security Response Center (MSRC)", "https://msrc.microsoft.com/update-guide/", "json_api", "api_key_env", "violet"),
    SourceSpec(2, "global", "Google Android Security Bulletins", "https://source.android.com/security/bulletin", "html_parser", "none", "violet"),
    SourceSpec(2, "global", "Google Chrome Releases", "https://chromereleases.googleblog.com/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Apple Security Updates", "https://support.apple.com/en-in/100100", "html_parser", "none", "violet"),
    SourceSpec(2, "global", "Mozilla Foundation Security Advisories", "https://www.mozilla.org/en-US/security/advisories/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Oracle Critical Patch Update", "https://www.oracle.com/security-alerts/", "manual_watch", "none", "violet"),
    SourceSpec(2, "global", "SAP Security Notes", "https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html", "manual_watch", "portal_session", "violet"),
    SourceSpec(2, "global", "Adobe Security Bulletins", "https://helpx.adobe.com/security.html", "html_parser", "none", "violet"),
    SourceSpec(2, "global", "NVIDIA Security Bulletins / PSIRT", "https://www.nvidia.com/en-us/security/", "html_parser", "none", "violet"),
    SourceSpec(2, "global", "Cisco Security Advisories", "https://sec.cloudapps.cisco.com/security/center/publicationListing.x", "rss", "none", "violet"),
    SourceSpec(2, "global", "Fortinet PSIRT", "https://www.fortiguard.com/psirt", "rss", "none", "violet"),
    SourceSpec(2, "global", "Palo Alto Networks Security Advisories", "https://security.paloaltonetworks.com/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Juniper Security Advisories", "https://supportportal.juniper.net/s/knowledge", "manual_watch", "portal_session", "violet"),
    SourceSpec(2, "global", "Ivanti Security Advisories", "https://forums.ivanti.com/s/security-advisories", "manual_watch", "none", "violet"),
    SourceSpec(2, "global", "VMware / Broadcom Security Advisories", "https://support.broadcom.com/web/ecx/security-advisory", "manual_watch", "portal_session", "violet"),
    SourceSpec(2, "global", "Atlassian Security Advisories", "https://confluence.atlassian.com/security/public-security-advisories-1236937381.html", "rss", "none", "violet"),
    SourceSpec(2, "global", "GitLab Security Releases", "https://about.gitlab.com/releases/categories/releases/", "rss", "none", "violet"),
    SourceSpec(2, "global", "GitHub Security Advisories", "https://github.com/advisories", "json_api", "api_key_env", "violet"),
    SourceSpec(2, "global", "Red Hat Security Advisories", "https://access.redhat.com/security/security-updates/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Ubuntu Security Notices", "https://ubuntu.com/security/notices", "rss", "none", "violet"),
    SourceSpec(2, "global", "Debian Security Advisories", "https://www.debian.org/security/", "rss", "none", "violet"),
    SourceSpec(2, "global", "SUSE Security Advisories", "https://www.suse.com/security/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Citrix Security Bulletins", "https://support.citrix.com/s/article/CTX693420-citrix-security-advisories-and-bulletins?language=en_US", "manual_watch", "none", "violet"),
    SourceSpec(2, "global", "F5 Security Advisories", "https://my.f5.com/manage/s/article/K000137353", "manual_watch", "portal_session", "violet"),
    SourceSpec(2, "global", "SonicWall Security Center", "https://psirt.global.sonicwall.com/", "html_parser", "none", "violet"),
    SourceSpec(2, "global", "Check Point Security Advisories", "https://support.checkpoint.com/", "manual_watch", "portal_session", "violet"),
    SourceSpec(2, "global", "AWS Security Bulletins", "https://aws.amazon.com/security/security-bulletins/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Microsoft Azure Updates / Security", "https://azure.microsoft.com/en-in/updates/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Google Cloud Security Bulletins", "https://cloud.google.com/support/bulletins", "rss", "none", "violet"),
    SourceSpec(2, "global", "Okta Security Trust Center", "https://trust.okta.com/", "rss", "none", "violet"),
    SourceSpec(2, "global", "Zoom Security Bulletins", "https://explore.zoom.us/en/trust/security/security-bulletin/", "html_parser", "none", "violet"),
    # Tier 3: OT / ICS Vendors
    SourceSpec(3, "global", "Siemens ProductCERT", "https://cert-portal.siemens.com/productcert/html/ssa_advisories_en.html", "html_parser", "none", "amber"),
    SourceSpec(3, "global", "Schneider Electric Security Notifications", "https://www.se.com/ww/en/work/support/cybersecurity/security-notifications.jsp", "manual_watch", "none", "amber"),
    SourceSpec(3, "global", "Rockwell Automation Security Advisories", "https://www.rockwellautomation.com/en-us/trust-center/security-advisories.html", "manual_watch", "none", "amber"),
    SourceSpec(3, "global", "Honeywell Product Security", "https://www.honeywell.com/us/en/product-security", "manual_watch", "none", "amber"),
    SourceSpec(3, "global", "ABB Cyber Security Alerts", "https://new.abb.com/cyber-security", "manual_watch", "none", "amber"),
    SourceSpec(3, "global", "Mitsubishi Electric Security Information", "https://www.mitsubishielectric.com/en/psirt/", "manual_watch", "none", "amber"),
    SourceSpec(3, "global", "Phoenix Contact PSIRT", "https://www.phoenixcontact.com/en-pc/products/product-security", "manual_watch", "none", "amber"),
    # Tier 4: Exploitation, Phishing, Malware, Abuse
    SourceSpec(4, "global", "Exploit-DB", "https://www.exploit-db.com/", "rss", "none", "crimson"),
    SourceSpec(4, "global", "SANS Internet Storm Center", "https://isc.sans.edu/", "rss", "none", "crimson"),
    SourceSpec(4, "global", "Shadowserver", "https://www.shadowserver.org/", "manual_watch", "api_key_env", "crimson"),
    SourceSpec(4, "global", "URLhaus (abuse.ch)", "https://urlhaus.abuse.ch/", "json_api", "none", "crimson"),
    SourceSpec(4, "global", "MalwareBazaar (abuse.ch)", "https://bazaar.abuse.ch/", "json_api", "api_key_env", "crimson"),
    SourceSpec(4, "global", "Feodo Tracker (abuse.ch)", "https://feodotracker.abuse.ch/", "json_api", "none", "crimson"),
    SourceSpec(4, "global", "ThreatFox (abuse.ch)", "https://threatfox.abuse.ch/", "json_api", "api_key_env", "crimson"),
    SourceSpec(4, "global", "OpenPhish", "https://openphish.com/", "html_parser", "none", "amber"),
    SourceSpec(4, "global", "PhishTank", "https://phishtank.org/", "json_api", "api_key_env", "amber"),
    SourceSpec(4, "global", "Spamhaus", "https://www.spamhaus.org/", "manual_watch", "api_key_env", "amber"),
    SourceSpec(4, "global", "AlienVault OTX", "https://otx.alienvault.com/", "json_api", "api_key_env", "cyan"),
    SourceSpec(4, "global", "CIRCL", "https://www.circl.lu/", "json_api", "none", "cyan"),
    SourceSpec(4, "global", "GreyNoise", "https://www.greynoise.io/", "json_api", "api_key_env", "cyan"),
    SourceSpec(4, "global", "Have I Been Pwned", "https://haveibeenpwned.com/", "json_api", "api_key_env", "slate"),
    # Tier 5: Research & Contextual Intelligence
    SourceSpec(5, "global", "Google Project Zero", "https://googleprojectzero.blogspot.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Cisco Talos Intelligence", "https://blog.talosintelligence.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Google Threat Intelligence / Mandiant blog", "https://cloud.google.com/blog/topics/threat-intelligence", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Microsoft Threat Intelligence", "https://www.microsoft.com/en-us/security/blog/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Kaspersky Securelist", "https://securelist.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "ESET WeLiveSecurity", "https://www.welivesecurity.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Trend Micro Research", "https://www.trendmicro.com/en_in/research.html", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Sophos X-Ops", "https://news.sophos.com/en-us/category/threat-research/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Rapid7 Research", "https://www.rapid7.com/blog/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "WatchTowr", "https://labs.watchtowr.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "BleepingComputer", "https://www.bleepingcomputer.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "SecurityWeek", "https://www.securityweek.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "Dark Reading", "https://www.darkreading.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "KrebsOnSecurity", "https://krebsonsecurity.com/", "rss", "none", "emerald"),
    SourceSpec(5, "global", "The Hacker News", "https://thehackernews.com/", "rss", "none", "emerald"),
    # Tier 6: India Digital Ecosystem
    SourceSpec(6, "india", "UIDAI", "https://uidai.gov.in/", "manual_watch", "none", "cyan"),
    SourceSpec(6, "india", "DigiLocker", "https://www.digilocker.gov.in/", "manual_watch", "none", "cyan"),
    SourceSpec(6, "india", "GSTN", "https://www.gstn.org.in/", "manual_watch", "none", "cyan"),
    SourceSpec(6, "india", "Income Tax India", "https://www.incometax.gov.in/", "manual_watch", "none", "cyan"),
    SourceSpec(6, "india", "National Informatics Centre (NIC)", "https://www.nic.in/", "manual_watch", "none", "cyan"),
)


def main() -> None:
    out = Path("scripts/tier_sources_catalog.json")
    payload = [asdict(s) for s in TIER_SOURCES]
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    by_mode: dict[str, int] = {}
    for s in TIER_SOURCES:
        by_mode[s.connector_mode] = by_mode.get(s.connector_mode, 0) + 1
    print(f"Total sources: {len(TIER_SOURCES)} -> {out}")
    print("By connector_mode:", by_mode)


if __name__ == "__main__":
    main()
