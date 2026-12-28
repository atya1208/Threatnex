from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.db.models import User, UserSession
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/reports/workbench", tags=["Report Studio Workbench"])


@dataclass(frozen=True)
class SectionBlockSpec:
    key: str
    label: str
    default_epistemic_label: str
    description: str


SECTION_BLOCKS: tuple[SectionBlockSpec, ...] = (
    SectionBlockSpec("title", "Title & Metadata", "observed_fact", "Report header and TLP."),
    SectionBlockSpec(
        "executive_summary",
        "Executive Summary",
        "analyst_assessment",
        "Concise plain-English briefing for decision makers.",
    ),
    SectionBlockSpec("scope", "Scope & Time Window", "observed_fact", "Coverage window and focus."),
    SectionBlockSpec("key_findings", "Key Findings", "analyst_assessment", "Bullet takeaways."),
    SectionBlockSpec(
        "threat_overview", "Threat Overview", "source_claim", "Primary threat context and impact."
    ),
    SectionBlockSpec(
        "advisory_summary", "Advisory Summary", "source_claim", "CERT-In / CISA / vendor digest."
    ),
    SectionBlockSpec(
        "ioc_table", "IOC Table (Defanged)", "observed_fact", "Non-clickable defanged indicators."
    ),
    SectionBlockSpec(
        "affected_entities", "Affected Entities", "source_claim", "Sectors, products, regions."
    ),
    SectionBlockSpec(
        "threat_actor_analysis",
        "Threat Actor Analysis",
        "hypothesis",
        "Attributed actor context with non-attribution caveats.",
    ),
    SectionBlockSpec(
        "malware_analysis", "Malware Analysis", "source_claim", "Family, capabilities, delivery."
    ),
    SectionBlockSpec(
        "attack_mapping", "MITRE ATT&CK Mapping", "source_claim", "Tactics and technique IDs."
    ),
    SectionBlockSpec("timeline", "Timeline", "observed_fact", "Observed chronological events."),
    SectionBlockSpec(
        "infrastructure_analysis",
        "Infrastructure Analysis",
        "observed_fact",
        "ASN, hosting, domains, and passive DNS notes.",
    ),
    SectionBlockSpec(
        "evidence_summary", "Evidence Summary", "observed_fact", "Linked hunts, feeds, snapshots."
    ),
    SectionBlockSpec(
        "confidence_assessment",
        "Confidence Assessment",
        "analyst_assessment",
        "Explicit separation of confidence vs. severity.",
    ),
    SectionBlockSpec(
        "gaps_limitations", "Gaps & Limitations", "hypothesis", "Unverified claims and blind spots."
    ),
    SectionBlockSpec(
        "recommendations",
        "Recommendations",
        "analyst_assessment",
        "Prioritized remediation, detection, and hardening actions.",
    ),
    SectionBlockSpec("appendix", "Appendix", "observed_fact", "Supplementary tables and notes."),
    SectionBlockSpec("sources", "Sources & References", "source_claim", "Citations & timestamps."),
)

SECTION_BLOCK_KEYS: frozenset[str] = frozenset(b.key for b in SECTION_BLOCKS)

REPORT_TYPES: tuple[str, ...] = (
    "Daily Threat Brief",
    "Weekly Intelligence Summary",
    "Incident Support Report",
    "Advisory Impact Report",
    "Threat Actor Profile",
    "Malware Profile",
    "Ransomware Activity Report",
    "Phishing / Brand Abuse Report",
    "Vulnerability Watch Report",
    "Executive Cyber Summary",
    "Sector Risk Report",
    "India Regulatory & Advisory Report",
)

OUTPUT_FORMATS: tuple[str, ...] = (
    "pdf",
    "docx",
    "html",
    "csv_annex",
    "txt_summary",
    "internal_share",
)

V1_STARTER_TEMPLATE_IDS: tuple[str, ...] = (
    "daily_threat_brief",
    "incident_support_report",
    "advisory_impact_report",
    "threat_actor_profile",
    "vulnerability_watch_report",
    "india_advisory_digest",
)


@dataclass(frozen=True)
class CanonicalTemplateSpec:
    template_id: str
    template_name: str
    report_type: str
    audience: str
    description: str
    default_sections: tuple[str, ...]
    required_sections: tuple[str, ...]
    optional_sections: tuple[str, ...]
    tone: str
    classification_label: str
    output_format_options: tuple[str, ...] = OUTPUT_FORMATS
    is_v1_starter: bool = False


CANONICAL_TEMPLATES: tuple[CanonicalTemplateSpec, ...] = (
    CanonicalTemplateSpec(
        template_id="daily_threat_brief",
        template_name="Daily Threat Brief",
        report_type="Daily Threat Brief",
        audience="SOC Analysts & Leads",
        description="Last 24h India & Global threat highlights, priority IOCs, and triage actions.",
        default_sections=(
            "title",
            "executive_summary",
            "key_findings",
            "ioc_table",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "executive_summary", "key_findings", "recommendations"),
        optional_sections=("advisory_summary", "timeline", "gaps_limitations"),
        tone="operational",
        classification_label="TLP:AMBER",
        is_v1_starter=True,
    ),
    CanonicalTemplateSpec(
        template_id="weekly_intelligence_summary",
        template_name="Weekly Intelligence Summary",
        report_type="Weekly Intelligence Summary",
        audience="SOC & Threat Intel Team",
        description="Weekly roll-up of active campaigns, exploited CVEs, and sector exposure.",
        default_sections=(
            "title",
            "executive_summary",
            "scope",
            "key_findings",
            "threat_overview",
            "affected_entities",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "executive_summary", "scope", "key_findings"),
        optional_sections=("attack_mapping", "confidence_assessment", "appendix"),
        tone="analytical",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="incident_support_report",
        template_name="Incident Support Report",
        report_type="Incident Support Report",
        audience="IR Team & SOC Leads",
        description="Tactical IR report with timeline, defanged artifacts, and containment steps.",
        default_sections=(
            "title",
            "executive_summary",
            "scope",
            "timeline",
            "ioc_table",
            "evidence_summary",
            "gaps_limitations",
            "recommendations",
        ),
        required_sections=("title", "executive_summary", "timeline", "ioc_table"),
        optional_sections=("infrastructure_analysis", "malware_analysis", "attack_mapping"),
        tone="technical",
        classification_label="TLP:AMBER+STRICT",
        is_v1_starter=True,
    ),
    CanonicalTemplateSpec(
        template_id="advisory_impact_report",
        template_name="Advisory Impact Report",
        report_type="Advisory Impact Report",
        audience="Security Engineering & Leadership",
        description="Maps CERT-In/CISA/vendor advisories to exposed assets and remediation steps.",
        default_sections=(
            "title",
            "executive_summary",
            "advisory_summary",
            "affected_entities",
            "confidence_assessment",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "advisory_summary", "affected_entities", "recommendations"),
        optional_sections=("ioc_table", "gaps_limitations", "appendix"),
        tone="operational",
        classification_label="TLP:GREEN",
        is_v1_starter=True,
    ),
    CanonicalTemplateSpec(
        template_id="threat_actor_profile",
        template_name="Threat Actor Profile",
        report_type="Threat Actor Profile",
        audience="CTI Analysts & Leadership",
        description="Structured actor dossier with non-attribution caveats and ATT&CK mapping.",
        default_sections=(
            "title",
            "executive_summary",
            "threat_actor_analysis",
            "attack_mapping",
            "infrastructure_analysis",
            "ioc_table",
            "confidence_assessment",
            "gaps_limitations",
            "sources",
        ),
        required_sections=("title", "executive_summary", "threat_actor_analysis", "sources"),
        optional_sections=("malware_analysis", "timeline", "appendix"),
        tone="analytical",
        classification_label="TLP:AMBER",
        is_v1_starter=True,
    ),
    CanonicalTemplateSpec(
        template_id="malware_profile",
        template_name="Malware Profile",
        report_type="Malware Profile",
        audience="Threat Hunters & Malware Analysts",
        description="Family overview, delivery vectors, behaviors, IOCs, and detection guidance.",
        default_sections=(
            "title",
            "executive_summary",
            "malware_analysis",
            "attack_mapping",
            "ioc_table",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "malware_analysis", "ioc_table"),
        optional_sections=("infrastructure_analysis", "evidence_summary", "appendix"),
        tone="technical",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="ransomware_activity_report",
        template_name="Ransomware Activity Report",
        report_type="Ransomware Activity Report",
        audience="SOC, IR & Executive Stakeholders",
        description="Tracks ransomware operators, extortion trends, TTPs, and defensive controls.",
        default_sections=(
            "title",
            "executive_summary",
            "threat_overview",
            "affected_entities",
            "attack_mapping",
            "ioc_table",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "executive_summary", "threat_overview", "recommendations"),
        optional_sections=("timeline", "threat_actor_analysis", "confidence_assessment"),
        tone="operational",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="phishing_brand_abuse_report",
        template_name="Phishing / Brand Abuse Report",
        report_type="Phishing / Brand Abuse Report",
        audience="SOC, Fraud & Brand Protection",
        description="Documents phishing lures, spoofed infrastructure, and takedown priorities.",
        default_sections=(
            "title",
            "executive_summary",
            "threat_overview",
            "infrastructure_analysis",
            "ioc_table",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "infrastructure_analysis", "ioc_table"),
        optional_sections=("timeline", "affected_entities", "appendix"),
        tone="operational",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="vulnerability_watch_report",
        template_name="Vulnerability Watch Report",
        report_type="Vulnerability Watch Report",
        audience="Vulnerability Management & SecOps",
        description="Prioritized CVE watch combining CVSS, CISA KEV, EPSS, and patch guidance.",
        default_sections=(
            "title",
            "executive_summary",
            "advisory_summary",
            "affected_entities",
            "confidence_assessment",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "advisory_summary", "affected_entities", "recommendations"),
        optional_sections=("ioc_table", "timeline", "gaps_limitations"),
        tone="technical",
        classification_label="TLP:GREEN",
        is_v1_starter=True,
    ),
    CanonicalTemplateSpec(
        template_id="executive_cyber_summary",
        template_name="Executive Cyber Summary",
        report_type="Executive Cyber Summary",
        audience="CISO & Executive Leadership",
        description=(
            "Jargon-free risk summary highlighting business exposure and priority decisions."
        ),
        default_sections=(
            "title",
            "executive_summary",
            "key_findings",
            "affected_entities",
            "confidence_assessment",
            "recommendations",
        ),
        required_sections=("title", "executive_summary", "key_findings", "recommendations"),
        optional_sections=("gaps_limitations", "sources"),
        tone="executive",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="sector_risk_report",
        template_name="Sector Risk Report",
        report_type="Sector Risk Report",
        audience="Sector Risk & Intelligence Leads",
        description="Assesses sector-targeted threats, regulatory context, and control priorities.",
        default_sections=(
            "title",
            "executive_summary",
            "scope",
            "threat_overview",
            "affected_entities",
            "confidence_assessment",
            "gaps_limitations",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "executive_summary", "affected_entities", "recommendations"),
        optional_sections=("threat_actor_analysis", "attack_mapping", "appendix"),
        tone="analytical",
        classification_label="TLP:AMBER",
    ),
    CanonicalTemplateSpec(
        template_id="india_advisory_digest",
        template_name="India Advisory Digest",
        report_type="India Regulatory & Advisory Report",
        audience="India SOC, Compliance & Leadership",
        description=(
            "CERT-In, NCIIPC, RBI, SEBI & P1 India advisory digest with remediation status."
        ),
        default_sections=(
            "title",
            "executive_summary",
            "advisory_summary",
            "affected_entities",
            "confidence_assessment",
            "recommendations",
            "sources",
        ),
        required_sections=("title", "advisory_summary", "affected_entities", "recommendations"),
        optional_sections=("ioc_table", "gaps_limitations", "appendix"),
        tone="executive",
        classification_label="TLP:GREEN",
        is_v1_starter=True,
    ),
)


def defang_text(value: str) -> str:
    """Safely defang URLs/domains/IPs so IOCs never render as clickable links."""
    return (
        value.strip()
        .replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
        .replace("@", "[@]")
    )


class WorkbenchAutofillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(min_length=1, max_length=80)
    hunt_ids: list[str] = Field(default_factory=list, max_length=25)
    iocs: list[str] = Field(default_factory=list, max_length=100)
    advisories: list[str] = Field(default_factory=list, max_length=50)
    actors: list[str] = Field(default_factory=list, max_length=25)
    date_from: str | None = Field(default=None, max_length=32)
    date_to: str | None = Field(default=None, max_length=32)
    watchlists: list[str] = Field(default_factory=list, max_length=25)


def build_autofill_context(payload: WorkbenchAutofillRequest) -> dict[str, Any]:
    tpl = next((t for t in CANONICAL_TEMPLATES if t.template_id == payload.template_id), None)
    if tpl is None:
        raise ValueError(f"Unknown template_id: {payload.template_id}")
    defanged_iocs = [defang_text(i) for i in payload.iocs if i.strip()]
    sections: dict[str, str] = {
        "title": f"{tpl.template_name} — {datetime.now(UTC).strftime('%Y-%m-%d')}",
        "scope": (
            f"Window: {payload.date_from or 'unspecified'} to {payload.date_to or 'present'} | "
            f"Watchlists: {', '.join(payload.watchlists) or 'India & Global Default'}"
        ),
        "ioc_table": "\n".join(f"- {ioc}" for ioc in defanged_iocs)
        if defanged_iocs
        else "No indicators attached.",
        "advisory_summary": "\n".join(f"- {adv}" for adv in payload.advisories if adv.strip())
        if payload.advisories
        else "No advisories attached.",
        "threat_actor_analysis": (
            "Actors referenced (attribution requires independent corroboration): "
            + ", ".join(a.strip() for a in payload.actors if a.strip())
            if payload.actors
            else "No threat actor attributed."
        ),
        "evidence_summary": (
            "Linked hunts: " + ", ".join(payload.hunt_ids)
            if payload.hunt_ids
            else "No hunt cases linked."
        ),
        "gaps_limitations": (
            "IP geolocation alone never confirms targeting. External claims require corroboration."
        ),
    }
    return {
        "template_id": tpl.template_id,
        "report_type": tpl.report_type,
        "classification_label": tpl.classification_label,
        "defanged_iocs": defanged_iocs,
        "generated_sections": sections,
        "generated_at_utc": datetime.now(UTC).isoformat(),
    }


@router.get("/catalog")
def get_workbench_catalog(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    return {
        "report_types": list(REPORT_TYPES),
        "section_blocks": [asdict(b) for b in SECTION_BLOCKS],
        "v1_starter_template_ids": list(V1_STARTER_TEMPLATE_IDS),
        "output_formats": list(OUTPUT_FORMATS),
        "templates": [asdict(t) for t in CANONICAL_TEMPLATES],
        "total_templates": len(CANONICAL_TEMPLATES),
    }


@router.post("/autofill")
def post_workbench_autofill(
    payload: WorkbenchAutofillRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
) -> dict[str, Any]:
    return build_autofill_context(payload)
