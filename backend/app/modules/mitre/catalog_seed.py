from __future__ import annotations

ATTACK_VERSION = "v20.1"
CATALOG_SCOPE_STARTER = "curated_starter"
STARTER_SCOPE_NOTE = (
    "Starter subset of Enterprise ATT&CK v20.1 — import the official STIX 2.1 Enterprise "
    "JSON bundle locally for full coverage (227 techniques / 479 sub-techniques)."
)

# Exact 15 Enterprise tactics for MITRE ATT&CK v20.1 (October 13, 2026) in kill-chain order
ENTERPRISE_TACTICS_V20_1: tuple[dict[str, object], ...] = (
    {
        "tactic_id": "TA0043",
        "name": "Reconnaissance",
        "short_name": "reconnaissance",
        "display_order": 1,
        "description": "Gather information to plan future adversary operations.",
    },
    {
        "tactic_id": "TA0042",
        "name": "Resource Development",
        "short_name": "resource-development",
        "display_order": 2,
        "description": "Establish infrastructure, accounts, or capabilities to support operations.",
    },
    {
        "tactic_id": "TA0001",
        "name": "Initial Access",
        "short_name": "initial-access",
        "display_order": 3,
        "description": "Gain an initial foothold within a target network or environment.",
    },
    {
        "tactic_id": "TA0002",
        "name": "Execution",
        "short_name": "execution",
        "display_order": 4,
        "description": "Run adversary-controlled code on a local or remote system.",
    },
    {
        "tactic_id": "TA0003",
        "name": "Persistence",
        "short_name": "persistence",
        "display_order": 5,
        "description": "Maintain a foothold across restarts, credential changes, or interruptions.",
    },
    {
        "tactic_id": "TA0004",
        "name": "Privilege Escalation",
        "short_name": "privilege-escalation",
        "display_order": 6,
        "description": "Obtain higher-level permissions on a system or network.",
    },
    {
        "tactic_id": "TA0005",
        "name": "Stealth",
        "short_name": "stealth",
        "display_order": 7,
        "description": "Avoid detection by blending in, hiding artifacts, or masquerading (v20.1).",
    },
    {
        "tactic_id": "TA0112",
        "name": "Defense Impairment",
        "short_name": "defense-impairment",
        "display_order": 8,
        "description": (
            "Degrade, disable, or interfere with security controls and telemetry (v20.1)."
        ),
    },
    {
        "tactic_id": "TA0006",
        "name": "Credential Access",
        "short_name": "credential-access",
        "display_order": 9,
        "description": "Steal account names, passwords, tokens, or authentication material.",
    },
    {
        "tactic_id": "TA0007",
        "name": "Discovery",
        "short_name": "discovery",
        "display_order": 10,
        "description": "Learn about the internal environment, accounts, hosts, and services.",
    },
    {
        "tactic_id": "TA0008",
        "name": "Lateral Movement",
        "short_name": "lateral-movement",
        "display_order": 11,
        "description": "Move through and control remote systems within the target environment.",
    },
    {
        "tactic_id": "TA0009",
        "name": "Collection",
        "short_name": "collection",
        "display_order": 12,
        "description": "Gather data of interest to the adversary's mission objective.",
    },
    {
        "tactic_id": "TA0011",
        "name": "Command and Control",
        "short_name": "command-and-control",
        "display_order": 13,
        "description": "Communicate with compromised systems to control them.",
    },
    {
        "tactic_id": "TA0010",
        "name": "Exfiltration",
        "short_name": "exfiltration",
        "display_order": 14,
        "description": "Steal and move collected data out of the target environment.",
    },
    {
        "tactic_id": "TA0040",
        "name": "Impact",
        "short_name": "impact",
        "display_order": 15,
        "description": "Manipulate, interrupt, or destroy systems and data availability/integrity.",
    },
)

# Clearly labeled curated_starter subset covering all 15 v20.1 tactics + 5 AI-focused v20 items
CURATED_STARTER_TECHNIQUES: tuple[dict[str, object], ...] = (
    {
        "technique_id": "T1595",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Active Scanning",
        "tactic_ids": ["TA0043"],
        "platforms": ["PRE"],
        "description": "Probe victim infrastructure to gather actionable targeting details.",
        "detection_guidance": "Monitor perimeter firewall/IDS for sweeping scan patterns.",
        "reference_url": "https://attack.mitre.org/techniques/T1595/",
    },
    {
        "technique_id": "T1588",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Obtain Capabilities",
        "tactic_ids": ["TA0042"],
        "platforms": ["PRE"],
        "description": "Acquire malware, exploits, or tooling prior to operations.",
        "detection_guidance": (
            "Track threat-intel reporting referencing adversary tool acquisition."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1588/",
    },
    {
        "technique_id": "T1608",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Stage Capabilities",
        "tactic_ids": ["TA0042"],
        "platforms": ["PRE"],
        "description": (
            "Upload, install, or otherwise prepare capabilities for use during targeting."
        ),
        "detection_guidance": "Monitor newly registered domains and external staging infra.",
        "reference_url": "https://attack.mitre.org/techniques/T1608/",
    },
    {
        "technique_id": "T1608.007",
        "parent_technique_id": "T1608",
        "is_subtechnique": True,
        "name": "Stage Capabilities: AI Result Poisoning",
        "tactic_ids": ["TA0042"],
        "platforms": ["PRE"],
        "description": (
            "Manipulate external data or corpora to bias AI-assisted search/answers (v20)."
        ),
        "detection_guidance": "Verify provenance and corroborate AI-retrieved security citations.",
        "reference_url": "https://attack.mitre.org/techniques/T1608/007/",
    },
    {
        "technique_id": "T1566",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Phishing",
        "tactic_ids": ["TA0001"],
        "platforms": ["Windows", "macOS", "Linux", "SaaS", "Office Suite"],
        "description": "Send deceptive messages to gain access to victim systems or credentials.",
        "detection_guidance": (
            "Inspect email authentication, attachments, and newly seen lure URLs."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1566/",
    },
    {
        "technique_id": "T1190",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Exploit Public-Facing Application",
        "tactic_ids": ["TA0001"],
        "platforms": ["Windows", "Linux", "macOS", "Network Devices", "Containers"],
        "description": "Exploit a vulnerability in an internet-facing service to gain access.",
        "detection_guidance": (
            "Correlate WAF/IDS alerts, CVE exposure, and unexpected child processes."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1190/",
    },
    {
        "technique_id": "T1699",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Direct Prompt Injection",
        "tactic_ids": ["TA0002"],
        "platforms": ["SaaS", "IaaS", "Linux", "Windows"],
        "description": (
            "Craft direct inputs instructing an AI model to bypass policies or act (v20)."
        ),
        "detection_guidance": "Log model tool-invocations and enforce least-privilege sandboxing.",
        "reference_url": "https://attack.mitre.org/techniques/T1699/",
    },
    {
        "technique_id": "T1698",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Indirect Prompt Injection",
        "tactic_ids": ["TA0002"],
        "platforms": ["SaaS", "IaaS", "Linux", "Windows"],
        "description": (
            "Embed instructions in retrieved documents or feeds consumed by AI agents (v20)."
        ),
        "detection_guidance": "Isolate untrusted content and gate privileged agent tool calls.",
        "reference_url": "https://attack.mitre.org/techniques/T1698/",
    },
    {
        "technique_id": "T1059",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Command and Scripting Interpreter",
        "tactic_ids": ["TA0002"],
        "platforms": ["Windows", "Linux", "macOS", "Network Devices"],
        "description": "Abuse command/script interpreters to execute commands or payloads.",
        "detection_guidance": (
            "Audit script-block logging, shell spawns, and encoded command lines."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1059/",
    },
    {
        "technique_id": "T1053",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Scheduled Task/Job",
        "tactic_ids": ["TA0002", "TA0003", "TA0004"],
        "platforms": ["Windows", "Linux", "macOS", "Containers"],
        "description": "Abuse task scheduling functionality for initial or recurring execution.",
        "detection_guidance": "Monitor cron, systemd timers, and schtasks creation events.",
        "reference_url": "https://attack.mitre.org/techniques/T1053/",
    },
    {
        "technique_id": "T1078",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Valid Accounts",
        "tactic_ids": ["TA0001", "TA0003", "TA0004", "TA0005"],
        "platforms": ["Windows", "Linux", "macOS", "Identity Provider", "SaaS", "IaaS"],
        "description": "Use compromised or legitimate credentials to maintain stealthy access.",
        "detection_guidance": "Alert on impossible travel, anomalous MFA, and privilege drift.",
        "reference_url": "https://attack.mitre.org/techniques/T1078/",
    },
    {
        "technique_id": "T1036",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Masquerading",
        "tactic_ids": ["TA0005"],
        "platforms": ["Windows", "Linux", "macOS", "Containers"],
        "description": "Manipulate artifact names or locations to appear legitimate or benign.",
        "detection_guidance": (
            "Compare binary signatures, paths, and process hashes against baselines."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1036/",
    },
    {
        "technique_id": "T1685",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Disable or Modify Tools",
        "tactic_ids": ["TA0112"],
        "platforms": ["Windows", "Linux", "macOS", "Containers", "IaaS"],
        "description": (
            "Impair or modify security tools and monitoring controls to blind defenders."
        ),
        "detection_guidance": (
            "Alert immediately on agent stops, policy tampering, or audit-log gaps."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1685/",
    },
    {
        "technique_id": "T1685.007",
        "parent_technique_id": "T1685",
        "is_subtechnique": True,
        "name": "Disable or Modify Tools: Impair Autonomous Defenses",
        "tactic_ids": ["TA0112"],
        "platforms": ["SaaS", "IaaS", "Linux", "Windows"],
        "description": (
            "Interfere with AI/autonomous security guardrails or triage pipelines (v20)."
        ),
        "detection_guidance": (
            "Monitor guardrail config edits, alert-suppression spikes, and overrides."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1685/007/",
    },
    {
        "technique_id": "T1003",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "OS Credential Dumping",
        "tactic_ids": ["TA0006"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Attempt to dump credentials from OS memory or authentication stores.",
        "detection_guidance": "Monitor suspicious process access to LSASS, SAM, or shadow stores.",
        "reference_url": "https://attack.mitre.org/techniques/T1003/",
    },
    {
        "technique_id": "T1082",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "System Information Discovery",
        "tactic_ids": ["TA0007"],
        "platforms": ["Windows", "Linux", "macOS", "IaaS", "Network Devices"],
        "description": "Gather detailed OS, hardware, and environment version metadata.",
        "detection_guidance": (
            "Correlate bursts of reconnaissance commands in short execution windows."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1082/",
    },
    {
        "technique_id": "T1021",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Remote Services",
        "tactic_ids": ["TA0008"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Use valid credentials and remote access services (RDP/SSH/SMB) laterally.",
        "detection_guidance": (
            "Track east-west authentication graphs and unusual administrative hops."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1021/",
    },
    {
        "technique_id": "T1005",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Data from Local System",
        "tactic_ids": ["TA0009"],
        "platforms": ["Windows", "Linux", "macOS", "Network Devices"],
        "description": "Search local drives and filesystems to collect sensitive information.",
        "detection_guidance": (
            "Monitor bulk file reads, staging archives, and sensitive share access."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1005/",
    },
    {
        "technique_id": "T1071",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Application Layer Protocol",
        "tactic_ids": ["TA0011"],
        "platforms": ["Windows", "Linux", "macOS", "Network Devices"],
        "description": "Communicate using standard protocols (HTTP/HTTPS/DNS) to blend C2 traffic.",
        "detection_guidance": (
            "Analyze beacon periodicity, JA3/TLS anomalies, and rare outbound hosts."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1071/",
    },
    {
        "technique_id": "T1700",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "AI-Enabled Exfiltration",
        "tactic_ids": ["TA0010"],
        "platforms": ["SaaS", "IaaS", "Linux", "Windows"],
        "description": (
            "Abuse AI features, summaries, or external model endpoints to steal data (v20)."
        ),
        "detection_guidance": (
            "Audit outbound AI API egress, token volume spikes, and DLP policies."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1700/",
    },
    {
        "technique_id": "T1041",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Exfiltration Over C2 Channel",
        "tactic_ids": ["TA0010"],
        "platforms": ["Windows", "Linux", "macOS"],
        "description": "Steal data by sending it over an existing command-and-control channel.",
        "detection_guidance": "Watch for asymmetric egress spikes on persistent outbound sessions.",
        "reference_url": "https://attack.mitre.org/techniques/T1041/",
    },
    {
        "technique_id": "T1486",
        "parent_technique_id": None,
        "is_subtechnique": False,
        "name": "Data Encrypted for Impact",
        "tactic_ids": ["TA0040"],
        "platforms": ["Windows", "Linux", "macOS", "ESXi"],
        "description": "Encrypt target files or volumes to interrupt access (ransomware).",
        "detection_guidance": (
            "Monitor rapid file-rename bursts, entropy spikes, and shadow deletion."
        ),
        "reference_url": "https://attack.mitre.org/techniques/T1486/",
    },
)
