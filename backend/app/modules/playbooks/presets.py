from __future__ import annotations

from typing import TypedDict


class PlaybookStepSpec(TypedDict):
    step: int
    action: str
    sources: list[str]
    expected_outputs: list[str]


class PlaybookPresetSpec(TypedDict):
    playbook_code: str
    title: str
    artifact_type: str
    category: str
    goal: str
    steps: list[PlaybookStepSpec]


# 10 Zero-Budget Artifact Workflows (WF-001..WF-010) + 3 CTI Analyst Playbooks (PB-001..PB-003).
PLAYBOOK_PRESETS: tuple[PlaybookPresetSpec, ...] = (
    {
        "playbook_code": "WF-001",
        "title": "IP Address Investigation",
        "artifact_type": "ip",
        "category": "artifact_workflow",
        "goal": "Assess whether an IP is malicious, scanner noise, benign, or needs pivots.",
        "steps": [
            {
                "step": 1,
                "action": "lookup_reputation",
                "sources": ["VirusTotal", "AlienVault OTX", "AbuseIPDB", "ThreatFox"],
                "expected_outputs": ["reputation", "feed_matches", "community_context"],
            },
            {
                "step": 2,
                "action": "check_scanner_or_noise_context",
                "sources": ["GreyNoise Community"],
                "expected_outputs": ["scanner_classification", "internet_noise_context"],
            },
            {
                "step": 3,
                "action": "collect_infrastructure_context",
                "sources": ["Shodan", "Censys Search", "IPinfo", "BGP.he.net"],
                "expected_outputs": ["open_ports", "service_banners", "asn", "hosting_provider"],
            },
            {
                "step": 4,
                "action": "resolve_reverse_dns_and_pivots",
                "sources": ["ViewDNS.info", "Reverse DNS"],
                "expected_outputs": ["hostname", "related_domains", "asn_related_context"],
            },
            {
                "step": 5,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["verdict", "confidence", "severity", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-002",
        "title": "Domain Investigation",
        "artifact_type": "domain",
        "category": "artifact_workflow",
        "goal": "Assess whether a domain is malicious, phishing-related, or suspicious.",
        "steps": [
            {
                "step": 1,
                "action": "lookup_reputation",
                "sources": ["VirusTotal", "AlienVault OTX", "OpenPhish", "PhishTank", "URLhaus"],
                "expected_outputs": ["reputation", "phishing_hits", "malware_delivery_hits"],
            },
            {
                "step": 2,
                "action": "analyze_web_behavior",
                "sources": ["urlscan.io"],
                "expected_outputs": ["page_title", "screenshot", "redirect_chain"],
            },
            {
                "step": 3,
                "action": "collect_dns_and_mail_context",
                "sources": ["ViewDNS.info", "MXToolbox", "DNSDumpster"],
                "expected_outputs": ["dns_records", "mx_records", "spf", "dmarc", "subdomains"],
            },
            {
                "step": 4,
                "action": "collect_certificate_and_history",
                "sources": ["crt.sh", "WHOIS", "Wayback Machine", "Netcraft"],
                "expected_outputs": ["certificate_issuer", "domain_age", "historical_snapshots"],
            },
            {
                "step": 5,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["verdict", "confidence", "severity", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-003",
        "title": "URL Investigation",
        "artifact_type": "url",
        "category": "artifact_workflow",
        "goal": "Assess whether a URL is phishing, malware delivery, or benign.",
        "steps": [
            {
                "step": 1,
                "action": "lookup_reputation",
                "sources": ["VirusTotal", "OpenPhish", "PhishTank", "URLhaus", "AlienVault OTX"],
                "expected_outputs": ["reputation", "phishing_hits", "malware_delivery_hits"],
            },
            {
                "step": 2,
                "action": "analyze_web_behavior",
                "sources": ["urlscan.io"],
                "expected_outputs": ["screenshot", "redirect_chain", "final_destination"],
            },
            {
                "step": 3,
                "action": "extract_embedded_artifacts",
                "sources": ["derived_from_previous_steps"],
                "expected_outputs": ["parent_domain", "ip", "downloaded_files"],
            },
            {
                "step": 4,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["verdict", "confidence", "severity", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-004",
        "title": "File Hash Investigation",
        "artifact_type": "hash",
        "category": "artifact_workflow",
        "goal": "Assess whether a file hash is linked to malware, dual-use tooling, or benign.",
        "steps": [
            {
                "step": 1,
                "action": "lookup_sample_reputation",
                "sources": ["VirusTotal", "MalwareBazaar", "AlienVault OTX"],
                "expected_outputs": ["malware_labels", "vendor_detections", "sample_presence"],
            },
            {
                "step": 2,
                "action": "collect_behavioral_context",
                "sources": ["Hybrid Analysis", "ANY.RUN Public"],
                "expected_outputs": ["process_tree", "network_connections", "dropped_files"],
            },
            {
                "step": 3,
                "action": "extract_network_and_family_pivots",
                "sources": ["MalwareBazaar", "VirusTotal"],
                "expected_outputs": [
                    "contacted_ips",
                    "domains",
                    "malware_family",
                    "related_hashes",
                ],
            },
            {
                "step": 4,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["verdict", "confidence", "severity", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-005",
        "title": "Email Address Investigation",
        "artifact_type": "email",
        "category": "artifact_workflow",
        "goal": "Assess whether an email is linked to phishing, spoofing, or breach exposure.",
        "steps": [
            {
                "step": 1,
                "action": "extract_email_domain",
                "sources": ["derived_from_input"],
                "expected_outputs": ["domain"],
            },
            {
                "step": 2,
                "action": "check_exposure_context",
                "sources": ["Have I Been Pwned"],
                "expected_outputs": ["breach_presence", "exposure_context"],
            },
            {
                "step": 3,
                "action": "investigate_domain_and_mail_security",
                "sources": ["VirusTotal", "OpenPhish", "MXToolbox", "crt.sh"],
                "expected_outputs": ["domain_reputation", "spf_dmarc", "phishing_associations"],
            },
            {
                "step": 4,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["verdict", "confidence", "severity", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-006",
        "title": "CVE Exploitation Investigation",
        "artifact_type": "cve",
        "category": "artifact_workflow",
        "goal": "Assess CVE relevance, active exploitation status, and operational patch urgency.",
        "steps": [
            {
                "step": 1,
                "action": "collect_cve_details",
                "sources": ["CVE.org", "NVD"],
                "expected_outputs": ["description", "cvss", "affected_products"],
            },
            {
                "step": 2,
                "action": "check_known_exploitation",
                "sources": ["CISA KEV", "AttackerKB", "Exploit-DB", "Packet Storm"],
                "expected_outputs": ["known_exploited_status", "public_exploit_availability"],
            },
            {
                "step": 3,
                "action": "collect_vendor_and_cert_context",
                "sources": ["CERT-In", "CERT/CC", "Vendor Advisories"],
                "expected_outputs": [
                    "patch_availability",
                    "mitigation_advice",
                    "regional_relevance",
                ],
            },
            {
                "step": 4,
                "action": "collect_threat_context_and_assess",
                "sources": ["BleepingComputer", "Cisco Talos", "Unit 42", "internal_ai"],
                "expected_outputs": ["actor_mentions", "verdict", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-007",
        "title": "TLS Certificate Clustering Investigation",
        "artifact_type": "certificate",
        "category": "artifact_workflow",
        "goal": "Pivot on certificate metadata to uncover lookalike domains and campaign clusters.",
        "steps": [
            {
                "step": 1,
                "action": "collect_certificate_transparency_data",
                "sources": ["crt.sh", "Censys Search"],
                "expected_outputs": ["issuer", "subject", "san_domains", "issue_date"],
            },
            {
                "step": 2,
                "action": "evaluate_certificate_pattern",
                "sources": ["derived_from_previous_steps"],
                "expected_outputs": ["lookalike_domains", "bulk_issue_pattern"],
            },
            {
                "step": 3,
                "action": "pivot_to_related_domains",
                "sources": ["VirusTotal", "OpenPhish", "urlscan.io"],
                "expected_outputs": ["domain_reputation", "phishing_hits", "page_behavior"],
            },
        ],
    },
    {
        "playbook_code": "WF-008",
        "title": "Phishing Campaign Cluster Investigation",
        "artifact_type": "campaign_or_cluster",
        "category": "artifact_workflow",
        "goal": "Investigate suspected phishing infrastructure, lure content, and brand abuse.",
        "steps": [
            {
                "step": 1,
                "action": "validate_against_phishing_feeds",
                "sources": ["OpenPhish", "PhishTank", "VirusTotal", "AlienVault OTX"],
                "expected_outputs": ["feed_hits", "reputation_context"],
            },
            {
                "step": 2,
                "action": "analyze_pages_and_redirects",
                "sources": ["urlscan.io", "Netcraft"],
                "expected_outputs": ["screenshots", "redirect_chain", "hosting_clues"],
            },
            {
                "step": 3,
                "action": "cluster_related_infrastructure",
                "sources": ["crt.sh", "MXToolbox", "ViewDNS.info"],
                "expected_outputs": ["related_domains", "shared_ips", "shared_certificates"],
            },
            {
                "step": 4,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": ["campaign_summary", "verdict", "recommended_next_steps"],
            },
        ],
    },
    {
        "playbook_code": "WF-009",
        "title": "Malware Family Investigation",
        "artifact_type": "malware",
        "category": "artifact_workflow",
        "goal": "Profile a malware family using public samples, sandbox behavior, and research.",
        "steps": [
            {
                "step": 1,
                "action": "collect_sample_context",
                "sources": ["MalwareBazaar", "VirusTotal", "AlienVault OTX"],
                "expected_outputs": ["family_names", "related_hashes", "community_context"],
            },
            {
                "step": 2,
                "action": "collect_behavioral_context",
                "sources": ["Hybrid Analysis", "ANY.RUN Public"],
                "expected_outputs": ["process_behavior", "network_iocs", "persistence_indicators"],
            },
            {
                "step": 3,
                "action": "collect_research_context",
                "sources": ["Cisco Talos", "Unit 42", "Microsoft Security Blog", "ESET Research"],
                "expected_outputs": ["campaign_context", "actor_links", "ttp_context"],
            },
        ],
    },
    {
        "playbook_code": "WF-010",
        "title": "Threat Actor Context Investigation",
        "artifact_type": "threat_actor",
        "category": "artifact_workflow",
        "goal": "Collect public context on a threat actor including campaigns, malware, and TTPs.",
        "steps": [
            {
                "step": 1,
                "action": "collect_public_reporting",
                "sources": ["Cisco Talos", "Unit 42", "Microsoft Security Blog", "Check Point"],
                "expected_outputs": ["actor_summary", "recent_activity", "campaigns", "targets"],
            },
            {
                "step": 2,
                "action": "collect_ioc_and_ttp_context",
                "sources": ["AlienVault OTX", "ThreatFox", "MITRE ATT&CK"],
                "expected_outputs": ["related_iocs", "ttps", "victimology"],
            },
            {
                "step": 3,
                "action": "generate_assessment",
                "sources": ["internal_ai"],
                "expected_outputs": [
                    "actor_profile_summary",
                    "confidence",
                    "recommended_next_steps",
                ],
            },
        ],
    },
    {
        "playbook_code": "PB-001",
        "title": "India Defense & Govt Advisory Triage",
        "artifact_type": "general",
        "category": "incident_triage",
        "goal": "Rapidly triage CERT-In / NCIIPC advisories for Indian public-sector exposure.",
        "steps": [
            {
                "step": 1,
                "action": "review_certin_nciipc_advisory",
                "sources": ["CERT-In", "NCIIPC"],
                "expected_outputs": ["affected_products", "severity", "advisory_id"],
            },
            {
                "step": 2,
                "action": "match_against_asset_watchlist",
                "sources": ["THREATNEX M50 Asset Watchlist"],
                "expected_outputs": ["impacted_assets", "owner_contacts"],
            },
            {
                "step": 3,
                "action": "issue_flash_brief_or_pir_update",
                "sources": ["THREATNEX M36 Report Studio", "M48 PIR/RFI"],
                "expected_outputs": ["executive_brief", "soc_hunting_tasks"],
            },
        ],
    },
    {
        "playbook_code": "PB-002",
        "title": "Active KEV Perimeter Exposure Sweep",
        "artifact_type": "cve",
        "category": "threat_hunting",
        "goal": "Hunt for active exploitation of newly added CISA KEV vulnerabilities.",
        "steps": [
            {
                "step": 1,
                "action": "validate_kev_and_poc",
                "sources": ["CISA KEV", "NVD", "AttackerKB"],
                "expected_outputs": ["cve_id", "exploit_patterns", "affected_versions"],
            },
            {
                "step": 2,
                "action": "run_perimeter_siem_waf_sweep",
                "sources": ["SIEM", "Firewall/WAF Logs"],
                "expected_outputs": ["probe_ips", "exploitation_hits"],
            },
            {
                "step": 3,
                "action": "escalate_patching_and_detections",
                "sources": ["THREATNEX M46 Detections", "M51 Sitrep"],
                "expected_outputs": ["sigma_rule", "patch_sla_ticket"],
            },
        ],
    },
    {
        "playbook_code": "PB-003",
        "title": "C2 Infrastructure Clustering & Pivot",
        "artifact_type": "ip",
        "category": "threat_hunting",
        "goal": "Expand a single C2 IP/domain into full staging relay and team-server clusters.",
        "steps": [
            {
                "step": 1,
                "action": "pivot_passive_dns_and_certs",
                "sources": ["crt.sh", "Censys Search", "Shodan", "ViewDNS.info"],
                "expected_outputs": ["shared_certs", "co_hosted_domains", "jarm_or_banners"],
            },
            {
                "step": 2,
                "action": "map_asn_and_hosting_patterns",
                "sources": ["BGP.he.net", "IPinfo", "ThreatFox"],
                "expected_outputs": ["asn_cluster", "staging_relays", "c2_servers"],
            },
            {
                "step": 3,
                "action": "publish_ioc_cluster_report",
                "sources": ["THREATNEX M30 Hunting Room", "M36 Report Studio"],
                "expected_outputs": ["kill_chain_graph", "blocklist_package"],
            },
        ],
    },
)
