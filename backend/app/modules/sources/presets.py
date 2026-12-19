from __future__ import annotations

from typing import TypedDict


class PresetSource(TypedDict):
    name: str
    url: str
    source_type: str
    category: str
    region: str
    poll_interval_minutes: int
    reliability_tier: str
    reliability_notes: str


# Authoritative public, ₹0 free sources — registered strictly as `never_fetched` in M11.
# Zero outbound HTTP/DNS requests occur during preset seeding.
PUBLIC_SOURCE_PRESETS: tuple[PresetSource, ...] = (
    {
        "name": "CERT-In Advisories",
        "url": "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01",
        "source_type": "advisory_feed",
        "category": "cert_advisory",
        "region": "india",
        "poll_interval_minutes": 180,
        "reliability_tier": "A_completely_reliable",
        "reliability_notes": "Official Indian national CERT advisories.",
    },
    {
        "name": "CISA Advisories & KEV",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "source_type": "rss",
        "category": "cert_advisory",
        "region": "global",
        "poll_interval_minutes": 120,
        "reliability_tier": "A_completely_reliable",
        "reliability_notes": "Official U.S. CISA cybersecurity advisories and alerts.",
    },
    {
        "name": "NVD CVE Feed (NIST)",
        "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "source_type": "json_api",
        "category": "vulnerability",
        "region": "global",
        "poll_interval_minutes": 180,
        "reliability_tier": "A_completely_reliable",
        "reliability_notes": "Authoritative NIST National Vulnerability Database REST API v2.0.",
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "source_type": "rss",
        "category": "news",
        "region": "global",
        "poll_interval_minutes": 60,
        "reliability_tier": "B_usually_reliable",
        "reliability_notes": "Widely corroborated cybersecurity news reporting; verify IOCs.",
    },
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "source_type": "rss",
        "category": "news",
        "region": "global",
        "poll_interval_minutes": 60,
        "reliability_tier": "B_usually_reliable",
        "reliability_notes": "Cybersecurity news aggregator; cross-check primary advisories.",
    },
    {
        "name": "Security Affairs",
        "url": "https://securityaffairs.com/feed",
        "source_type": "rss",
        "category": "threat_research",
        "region": "global",
        "poll_interval_minutes": 120,
        "reliability_tier": "C_fairly_reliable",
        "reliability_notes": "Independent security news & research; corroborate technical claims.",
    },
)
