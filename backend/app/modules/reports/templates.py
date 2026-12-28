from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReportSectionSpec:
    key: str
    heading: str
    epistemic_label: str = "analyst_assessment"
    default_body: str = "Not Established / Not Available"


@dataclass(frozen=True)
class ReportTemplateSpec:
    key: str
    name: str
    category: str
    description: str
    recommended_contexts: tuple[str, ...]
    default_visuals: dict[str, object]
    sections: tuple[ReportSectionSpec, ...]


def _std_visuals(
    *,
    process_flow: bool = True,
    timeline: bool = False,
    severity_chart: bool = True,
    mitre_matrix: bool = False,
) -> dict[str, object]:
    return {
        "style": "monochrome_print",
        "show_process_flow": process_flow,
        "show_timeline": timeline,
        "show_severity_chart": severity_chart,
        "show_mitre_matrix": mitre_matrix,
        "show_source_coverage": True,
    }


REPORT_TEMPLATES: tuple[ReportTemplateSpec, ...] = (
    ReportTemplateSpec(
        key="apt_assessment",
        name="APT Assessment",
        category="Strategic",
        description="Structured assessment of suspected advanced persistent threat activity.",
        recommended_contexts=("threat_actor", "campaign"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("attribution", "Attribution Assessment", "hypothesis"),
            ReportSectionSpec("targeting", "Targeting & Victimology", "source_claim"),
            ReportSectionSpec("ttps", "TTPs & MITRE ATT&CK Mapping", "source_claim"),
            ReportSectionSpec("infrastructure", "Infrastructure & Indicators", "observed_fact"),
            ReportSectionSpec("recommendations", "Defensive Recommendations"),
        ),
    ),
    ReportTemplateSpec(
        key="malware_analysis",
        name="Malware Analysis",
        category="Technical",
        description="Technical profile of malware family capabilities, behaviours, and IOCs.",
        recommended_contexts=("malware", "ioc"),
        default_visuals=_std_visuals(process_flow=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("overview", "Family Overview & Aliases", "source_claim"),
            ReportSectionSpec("capabilities", "Capabilities & Behaviours", "source_claim"),
            ReportSectionSpec("delivery", "Delivery & Execution Flow", "analyst_assessment"),
            ReportSectionSpec("indicators", "Associated Defanged Indicators", "observed_fact"),
            ReportSectionSpec("mitigation", "Detection & Containment Guidance"),
        ),
    ),
    ReportTemplateSpec(
        key="ransomware_intelligence",
        name="Ransomware Intelligence",
        category="Operational",
        description="Operational brief covering extortion group activity, vectors, and defenses.",
        recommended_contexts=("threat_actor", "malware", "campaign"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("initial_access", "Initial Access & Pre-Encryption", "source_claim"),
            ReportSectionSpec("impact", "Encryption & Extortion Profile", "source_claim"),
            ReportSectionSpec("victim_sectors", "Observed Target Sectors", "source_claim"),
            ReportSectionSpec("defenses", "Backup, Containment & Hardening"),
        ),
    ),
    ReportTemplateSpec(
        key="phishing_fraud_campaign",
        name="Phishing & Fraud Campaign",
        category="Operational",
        description="Analysis of social engineering lures, sender infrastructure, and IOCs.",
        recommended_contexts=("campaign", "ioc", "intel_item"),
        default_visuals=_std_visuals(process_flow=True, timeline=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("lure_analysis", "Lure & Delivery Mechanism", "source_claim"),
            ReportSectionSpec("infrastructure", "Domains, URLs & Mail Indicators", "observed_fact"),
            ReportSectionSpec("user_impact", "Credential & Financial Risk"),
            ReportSectionSpec("controls", "Email & Identity Mitigations"),
        ),
    ),
    ReportTemplateSpec(
        key="vulnerability_exploitation",
        name="Vulnerability Exploitation",
        category="Technical",
        description="CVE exploitation summary covering CVSS, KEV status, and remediation.",
        recommended_contexts=("vulnerability", "certin_advisory"),
        default_visuals=_std_visuals(process_flow=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("cve_overview", "CVE & Affected Products", "source_claim"),
            ReportSectionSpec("exploitation", "Exploitation & KEV Status", "source_claim"),
            ReportSectionSpec("exposure", "Organizational Exposure Assessment"),
            ReportSectionSpec("remediation", "Patching & Compensating Controls"),
        ),
    ),
    ReportTemplateSpec(
        key="ioc_infrastructure",
        name="IOC & Infrastructure Report",
        category="Tactical",
        description="Grounded dossier of indicator enrichment, reputation, and risk assessment.",
        recommended_contexts=("ioc",),
        default_visuals=_std_visuals(process_flow=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("indicator_profile", "Indicator Classification", "observed_fact"),
            ReportSectionSpec("enrichment", "Passive Enrichment Findings", "source_claim"),
            ReportSectionSpec("risk_rationale", "Risk Band & Limitations"),
            ReportSectionSpec("blocking", "Defensive Blocking Guidance"),
        ),
    ),
    ReportTemplateSpec(
        key="threat_actor_profile",
        name="Threat Actor Profile",
        category="Strategic",
        description="Comprehensive adversary dossier with aliases, motivations, and evidence.",
        recommended_contexts=("threat_actor",),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("identity", "Aliases, Origin & Motivation", "source_claim"),
            ReportSectionSpec("operations", "Observed Campaigns & Malware", "source_claim"),
            ReportSectionSpec("ttps", "MITRE ATT&CK Profile", "source_claim"),
            ReportSectionSpec("confidence_notes", "Attribution Confidence & Gaps", "hypothesis"),
        ),
    ),
    ReportTemplateSpec(
        key="cyber_threat_landscape",
        name="Cyber Threat Landscape",
        category="Strategic",
        description="Periodic overview of regional/sector threats across curated intelligence.",
        recommended_contexts=("blank", "intel_item"),
        default_visuals=_std_visuals(process_flow=False, timeline=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("key_trends", "Key Threat Trends", "analyst_assessment"),
            ReportSectionSpec("regional_focus", "Regional & CERT-In Highlights", "source_claim"),
            ReportSectionSpec("priority_risks", "Top Risks & Outlook"),
            ReportSectionSpec("actions", "Leadership Priorities"),
        ),
    ),
    ReportTemplateSpec(
        key="incident_analysis",
        name="Incident Analysis Report",
        category="Operational",
        description="Post-incident CTI analysis tying observed IOCs, root cause, and lessons.",
        recommended_contexts=("campaign", "ioc", "hunt_case"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("timeline", "Incident Chronology", "observed_fact"),
            ReportSectionSpec("root_cause", "Initial Access & Root Cause", "hypothesis"),
            ReportSectionSpec("scope", "Affected Assets & Indicators", "observed_fact"),
            ReportSectionSpec("remediation", "Containment & Lessons Learned"),
        ),
    ),
    ReportTemplateSpec(
        key="threat_campaign_correlation",
        name="Threat Campaign Correlation",
        category="Operational",
        description="Cross-entity correlation connecting actors, malware, CVEs, and timelines.",
        recommended_contexts=("campaign", "threat_actor", "malware"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("cluster_basis", "Correlation Evidence Basis", "source_claim"),
            ReportSectionSpec("kill_chain", "Kill-Chain Progression", "analyst_assessment"),
            ReportSectionSpec("gaps", "Competing Hypotheses & Gaps", "hypothesis"),
            ReportSectionSpec("recommendations", "Hunting & Detection Actions"),
        ),
    ),
    ReportTemplateSpec(
        key="security_advisory_certin",
        name="Security Advisory (CERT-In)",
        category="Advisory",
        description="CERT-In grounded advisory brief with affected software, CVEs, and patches.",
        recommended_contexts=("certin_advisory", "vulnerability"),
        default_visuals=_std_visuals(process_flow=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Advisory Summary"),
            ReportSectionSpec("affected", "Affected Software & Systems", "source_claim"),
            ReportSectionSpec("technical_detail", "Technical Impact & CVEs", "source_claim"),
            ReportSectionSpec("guidance", "Remediation & Mitigation Steps"),
        ),
    ),
    ReportTemplateSpec(
        key="threat_hunting_detection",
        name="Threat Hunting & Detection",
        category="Tactical",
        description="Hypothesis-driven hunting report with YARA, Sigma, Snort, and query drafts.",
        recommended_contexts=("hunt_case", "ioc", "malware", "campaign"),
        default_visuals=_std_visuals(process_flow=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Hunt Objective & Scope"),
            ReportSectionSpec("hypothesis", "Threat Hypothesis", "hypothesis"),
            ReportSectionSpec("findings", "Observed Findings & Limitations", "observed_fact"),
            ReportSectionSpec("detections", "Detection Engineering Notes"),
            ReportSectionSpec("next_steps", "Follow-Up Hunts & Tuning"),
        ),
    ),
    ReportTemplateSpec(
        key="daily_weekly_brief",
        name="Daily / Weekly Threat Brief",
        category="Briefing",
        description="Concise briefing roll-up covering top advisories, CVEs, and open items.",
        recommended_contexts=("blank", "intel_item"),
        default_visuals=_std_visuals(process_flow=False, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Key Takeaways"),
            ReportSectionSpec("top_advisories", "Priority Advisories & CVEs", "source_claim"),
            ReportSectionSpec("active_threats", "Notable Campaigns & Actors", "source_claim"),
            ReportSectionSpec("recommended_actions", "Immediate Analyst Actions"),
        ),
    ),
    ReportTemplateSpec(
        key="data_breach_assessment",
        name="Data Breach Assessment",
        category="Operational",
        description="Impact assessment covering exposure scope, claims, and response steps.",
        recommended_contexts=("campaign", "intel_item", "threat_actor"),
        default_visuals=_std_visuals(process_flow=True, timeline=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("exposure_claims", "Reported Exposure Claims", "source_claim"),
            ReportSectionSpec("verification", "Verification Status & Gaps", "not_established"),
            ReportSectionSpec("risk_impact", "Regulatory & Operational Risk"),
            ReportSectionSpec("response", "Containment & Notification Checklist"),
        ),
    ),
    ReportTemplateSpec(
        key="identity_threat_assessment",
        name="Identity Threat Assessment",
        category="Technical",
        description="Assessment of credential theft, token abuse, MFA bypass, and account risks.",
        recommended_contexts=("ioc", "campaign", "threat_actor"),
        default_visuals=_std_visuals(process_flow=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("attack_vectors", "Credential & Session Vectors", "source_claim"),
            ReportSectionSpec("indicators", "Related Identity Indicators", "observed_fact"),
            ReportSectionSpec("controls", "IAM, MFA & Session Hardening"),
        ),
    ),
    ReportTemplateSpec(
        key="cloud_threat_assessment",
        name="Cloud Threat Assessment",
        category="Technical",
        description="Assessment of cloud control-plane abuse, misconfigurations, and workloads.",
        recommended_contexts=("vulnerability", "campaign", "intel_item"),
        default_visuals=_std_visuals(process_flow=True, severity_chart=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("cloud_scope", "Cloud Services & Exposure", "source_claim"),
            ReportSectionSpec("ttps", "Cloud TTPs & ATT&CK Mapping", "source_claim"),
            ReportSectionSpec("mitigation", "Guardrails, Logging & Remediation"),
        ),
    ),
    ReportTemplateSpec(
        key="plain_english_cti_briefing",
        name="Plain-English Executive CTI Briefing",
        category="Executive",
        description=(
            "Clear, jargon-free executive threat briefing covering actor context, kill-chain "
            "flow, impact, defanged IOCs, and actionable mitigations."
        ),
        recommended_contexts=("blank", "campaign", "threat_actor", "malware", "intel_item"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Summary"),
            ReportSectionSpec("threat_actor_overview", "Threat & Actor Overview", "source_claim"),
            ReportSectionSpec("kill_chain_flow", "Kill-Chain / Attack Flow", "analyst_assessment"),
            ReportSectionSpec("impact_exposure", "Impact & Exposure", "analyst_assessment"),
            ReportSectionSpec("defanged_iocs", "Defanged IOCs", "observed_fact"),
            ReportSectionSpec("actionable_mitigations", "Actionable Mitigations"),
        ),
    ),
    ReportTemplateSpec(
        key="daily_threat_brief",
        name="Daily Threat Brief",
        category="Operational",
        description=(
            "Daily SOC briefing summarizing top India & Global threats, active campaigns, "
            "priority IOCs, and immediate triage actions."
        ),
        recommended_contexts=("intel_item", "ioc", "campaign"),
        default_visuals=_std_visuals(process_flow=False, timeline=True, severity_chart=True),
        sections=(
            ReportSectionSpec("key_takeaways", "Key Takeaways (Last 24h)"),
            ReportSectionSpec(
                "india_global_highlights", "India & Global Highlights", "source_claim"
            ),
            ReportSectionSpec("priority_iocs", "Priority Defanged IOCs", "observed_fact"),
            ReportSectionSpec("recommended_actions", "Immediate SOC Actions"),
        ),
    ),
    ReportTemplateSpec(
        key="incident_support_report",
        name="Incident Support Report",
        category="Tactical",
        description=(
            "Tactical incident-response support report with timeline, observed artifacts, "
            "hunt findings, containment steps, and intelligence gaps."
        ),
        recommended_contexts=("ioc", "malware", "campaign"),
        default_visuals=_std_visuals(process_flow=True, timeline=True, mitre_matrix=True),
        sections=(
            ReportSectionSpec("incident_summary", "Incident Summary & Scope"),
            ReportSectionSpec("timeline", "Observed Activity Timeline", "observed_fact"),
            ReportSectionSpec("indicators", "Confirmed & Defanged IOCs", "observed_fact"),
            ReportSectionSpec("containment", "Containment & Eradication Guidance"),
            ReportSectionSpec("intel_gaps", "Intelligence Gaps & Follow-Up", "hypothesis"),
        ),
    ),
    ReportTemplateSpec(
        key="india_advisory_digest",
        name="India Advisory Digest",
        category="Strategic",
        description=(
            "Consolidated digest of CERT-In advisories and P1 India-priority threats "
            "mapped to affected sectors, severity, and remediation deadlines."
        ),
        recommended_contexts=("certin_advisory", "vulnerability", "intel_item"),
        default_visuals=_std_visuals(process_flow=False, timeline=True, severity_chart=True),
        sections=(
            ReportSectionSpec("exec_overview", "Executive Overview (India Priority)"),
            ReportSectionSpec("certin_summary", "CERT-In Advisories Covered", "source_claim"),
            ReportSectionSpec(
                "sector_exposure", "Affected Sectors & Exposure", "analyst_assessment"
            ),
            ReportSectionSpec("patch_guidance", "Remediation & Compliance Actions"),
        ),
    ),
    ReportTemplateSpec(
        key="vulnerability_impact_report",
        name="Vulnerability Impact Report",
        category="Technical",
        description=(
            "Technical vulnerability impact brief combining CVSS, CISA KEV status, "
            "EPSS risk context, exploit indicators, and patch prioritization."
        ),
        recommended_contexts=("vulnerability", "certin_advisory", "ioc"),
        default_visuals=_std_visuals(process_flow=True, severity_chart=True, mitre_matrix=False),
        sections=(
            ReportSectionSpec("exec_summary", "Executive Risk Summary"),
            ReportSectionSpec("affected_tech", "Affected Products & Versions", "source_claim"),
            ReportSectionSpec("kev_epss", "KEV / EPSS & Active Exploitation", "observed_fact"),
            ReportSectionSpec("mitigation", "Patching & Compensating Controls"),
        ),
    ),
)

TEMPLATE_MAP: dict[str, ReportTemplateSpec] = {t.key: t for t in REPORT_TEMPLATES}


def get_template(template_key: str) -> ReportTemplateSpec | None:
    return TEMPLATE_MAP.get(template_key)


def build_default_sections(template: ReportTemplateSpec) -> list[dict[str, object]]:
    return [
        {
            "id": f"sec-{idx + 1}",
            "key": spec.key,
            "heading": spec.heading,
            "body": spec.default_body,
            "epistemic_label": spec.epistemic_label,
            "enabled": True,
            "order": idx,
        }
        for idx, spec in enumerate(template.sections)
    ]
