from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    IntelligenceSource,
    IOCEnrichmentRecord,
    IOCRiskAssessment,
    MalwareFamily,
    ThreatActor,
    Vulnerability,
)
from app.modules.recommendations.schemas import CATEGORY_TO_TEMPLATE

ENGINE_VERSION = "p4.1"

_RELIABILITY_SCORE: dict[str, int] = {
    "A": 30,
    "B": 25,
    "C": 18,
    "D": 12,
    "E": 6,
    "F": 4,
}
_SEVERITY_BONUS: dict[str, int] = {
    "critical": 20,
    "high": 15,
    "medium": 9,
    "low": 4,
    "info": 2,
    "unknown": 3,
}
_FRESHNESS_SCORE: dict[str, int] = {
    "fresh": 20,
    "aging": 12,
    "stale": 3,
    "unknown": 6,
}

_KNOWN_SECTORS: tuple[str, ...] = (
    "defence",
    "government",
    "bfsi",
    "telecom",
    "energy",
    "healthcare",
    "education",
    "manufacturing",
    "aviation",
    "it",
)
_KNOWN_REGIONS: tuple[str, ...] = (
    "india",
    "south_asia",
    "apac",
    "global",
    "europe",
    "north_america",
)


@dataclass(slots=True)
class CandidateRecommendation:
    dedup_key: str
    category: str
    title: str
    why_suggested: str
    relevance_score: int
    severity: str
    source_reliability: str | None
    confidence: int
    epistemic_label: str
    data_freshness: str
    date_range_start: datetime | None
    date_range_end: datetime | None
    sectors: list[str]
    regions: list[str]
    trigger_entities: list[dict[str, object]]
    suggested_questions: list[str]
    recommended_pivots: list[str]
    recommended_template_key: str
    limitations: str | None
    signal_breakdown: dict[str, int]


def _tier_letter(raw: str | None) -> str | None:
    if not raw:
        return None
    ch = raw.strip().upper()[:1]
    return ch if ch in ("A", "B", "C", "D", "E", "F") else None


def _compute_freshness(dt: datetime | None, now: datetime) -> str:
    if dt is None:
        return "unknown"
    ts = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    age_days = (now - ts).total_seconds() / 86400.0
    if age_days <= 7.0:
        return "fresh"
    if age_days <= 30.0:
        return "aging"
    return "stale"


def _extract_sectors(text: str, explicit: list[str] | None = None) -> list[str]:
    found: set[str] = {str(s).strip().lower() for s in (explicit or []) if str(s).strip()}
    low = text.lower()
    for sec in _KNOWN_SECTORS:
        if sec in low:
            found.add(sec)
    if any(k in low for k in ("bank", "financial", "upi", "payment", "rbi")):
        found.add("bfsi")
    if any(k in low for k in ("defense", "military")):
        found.add("defence")
    if any(k in low for k in ("ministry", "gov.in", "public sector", "cert-in")):
        found.add("government")
    return sorted(found)


def _extract_regions(text: str, explicit: list[str] | None = None) -> list[str]:
    found: set[str] = {str(r).strip().lower() for r in (explicit or []) if str(r).strip()}
    low = text.lower()
    for reg in _KNOWN_REGIONS:
        if reg.replace("_", " ") in low or reg in low:
            found.add(reg)
    if any(k in low for k in ("cert-in", "civn", "ciad", "indian", ".in")):
        found.add("india")
    return sorted(found)


def _score_candidate(
    *,
    reliability: str | None,
    freshness: str,
    severity: str,
    sectors: list[str],
    regions: list[str],
    focus_sectors: set[str],
    focus_regions: set[str],
    evidence_gap_score: int,
    novelty_penalty: int = 0,
) -> tuple[int, int, dict[str, int]]:
    rel_score = _RELIABILITY_SCORE.get(reliability or "", 10)
    fresh_score = _FRESHNESS_SCORE.get(freshness, 6)
    sev_score = _SEVERITY_BONUS.get(severity, 3)

    sec_reg = 0
    if "india" in regions:
        sec_reg += 6
    if focus_sectors and (set(sectors) & focus_sectors):
        sec_reg += 10
    if focus_regions and (set(regions) & focus_regions):
        sec_reg += 8
    sec_reg = min(sec_reg, 20)

    gap = max(0, min(evidence_gap_score, 20))
    pen = max(0, min(novelty_penalty, 25))
    total = max(0, min(100, rel_score + fresh_score + sev_score + sec_reg + gap - pen))

    # Confidence strictly capped <= 90; reflects reliability + freshness + lower gap
    base_conf = 35
    if reliability in ("A", "B"):
        base_conf += 28
    elif reliability in ("C", "D"):
        base_conf += 14
    if freshness == "fresh":
        base_conf += 14
    elif freshness == "aging":
        base_conf += 7
    if evidence_gap_score >= 12:
        base_conf -= 8
    if novelty_penalty >= 10:
        base_conf -= 8
    confidence = max(20, min(90, base_conf))

    breakdown = {
        "source_reliability_score": rel_score,
        "freshness_score": fresh_score,
        "severity_score": sev_score,
        "sector_region_score": sec_reg,
        "evidence_gap_score": gap,
        "novelty_penalty": -pen,
    }
    return total, confidence, breakdown


def _defang_text(value: str | None) -> str | None:
    if not value:
        return None
    return (
        value.strip()
        .replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
    )


def generate_candidates(
    db: Session,
    *,
    org_id: UUID,
    window_days: int = 30,
    focus_sectors: list[str] | None = None,
    focus_regions: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[list[CandidateRecommendation], int]:
    """Pure deterministic offline topic recommendation engine (zero network/AI calls)."""
    ref_now = now or datetime.now(UTC)
    cutoff = ref_now - timedelta(days=window_days)
    f_sectors = {s.strip().lower() for s in (focus_sectors or []) if s.strip()}
    f_regions = {r.strip().lower() for r in (focus_regions or []) if r.strip()}

    sources = list(
        db.execute(
            select(IntelligenceSource).where(
                or_(
                    IntelligenceSource.organization_id.is_(None),
                    IntelligenceSource.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    source_tier: dict[UUID, str | None] = {s.id: _tier_letter(s.reliability_tier) for s in sources}

    advisories = list(
        db.execute(
            select(CertInAdvisory)
            .where(
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == org_id,
                )
            )
            .limit(100)
        )
        .scalars()
        .all()
    )
    items = list(
        db.execute(
            select(IntelligenceItem)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == org_id,
                )
            )
            .limit(150)
        )
        .scalars()
        .all()
    )
    actors = list(
        db.execute(
            select(ThreatActor)
            .where(
                or_(
                    ThreatActor.organization_id.is_(None),
                    ThreatActor.organization_id == org_id,
                )
            )
            .limit(80)
        )
        .scalars()
        .all()
    )
    malware_list = list(
        db.execute(
            select(MalwareFamily)
            .where(
                or_(
                    MalwareFamily.organization_id.is_(None),
                    MalwareFamily.organization_id == org_id,
                )
            )
            .limit(80)
        )
        .scalars()
        .all()
    )
    campaigns = list(
        db.execute(
            select(Campaign)
            .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
            .limit(80)
        )
        .scalars()
        .all()
    )
    vulns = list(
        db.execute(
            select(Vulnerability)
            .where(
                or_(
                    Vulnerability.organization_id.is_(None),
                    Vulnerability.organization_id == org_id,
                )
            )
            .limit(80)
        )
        .scalars()
        .all()
    )
    iocs = list(
        db.execute(select(IOC).where(IOC.organization_id == org_id).limit(120)).scalars().all()
    )
    enrichment_rows = list(
        db.execute(
            select(IOCEnrichmentRecord)
            .where(IOCEnrichmentRecord.organization_id == org_id)
            .limit(200)
        )
        .scalars()
        .all()
    )
    risk_rows = list(
        db.execute(
            select(IOCRiskAssessment).where(IOCRiskAssessment.organization_id == org_id).limit(200)
        )
        .scalars()
        .all()
    )
    hunt_cases = list(
        db.execute(select(HuntCase).where(HuntCase.organization_id == org_id)).scalars().all()
    )

    scanned = (
        len(advisories)
        + len(items)
        + len(actors)
        + len(malware_list)
        + len(campaigns)
        + len(vulns)
        + len(iocs)
    )
    if scanned == 0:
        return [], 0

    enriched_ioc_ids = {r.ioc_id for r in enrichment_rows if r.status == "ok"}
    risk_by_ioc: dict[UUID, IOCRiskAssessment] = {r.ioc_id: r for r in risk_rows}
    hunt_titles_lower = " ".join(f"{c.title} {c.hypothesis or ''}".lower() for c in hunt_cases)

    candidates: list[CandidateRecommendation] = []

    def _emit(c: CandidateRecommendation) -> None:
        candidates.append(c)

    # 1. CERT-In Advisories (certin_gov_advisory)
    for adv in advisories:
        dt = adv.published_at or adv.collected_at
        if dt is not None and (dt if dt.tzinfo else dt.replace(tzinfo=UTC)) < cutoff:
            continue
        if adv.severity not in ("critical", "high", "medium"):
            continue
        rel = source_tier.get(adv.source_id) if adv.source_id else "A"
        fresh = _compute_freshness(adv.published_at or adv.collected_at, ref_now)
        text_blob = f"{adv.advisory_id} {adv.title} {adv.summary or ''}"
        sectors = _extract_sectors(text_blob)
        regions = _extract_regions(text_blob, ["india"])
        in_hunt = adv.advisory_id.lower() in hunt_titles_lower
        gap = 15 if not in_hunt and adv.severity in ("critical", "high") else 6
        score, conf, brk = _score_candidate(
            reliability=rel or "A",
            freshness=fresh,
            severity=adv.severity,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=gap,
            novelty_penalty=10 if in_hunt else 0,
        )
        lims = []
        if adv.published_at is None:
            lims.append("Source publication timestamp missing; collected_at used for freshness.")
        if not adv.cve_ids:
            lims.append("No CVE IDs extracted from advisory metadata.")
        _emit(
            CandidateRecommendation(
                dedup_key=f"certin_gov_advisory:{adv.advisory_id.lower()}",
                category="certin_gov_advisory",
                title=f"Investigate {adv.advisory_id}: {adv.title[:180]}",
                why_suggested=(
                    f"CERT-In {adv.severity}-severity advisory "
                    + (
                        "with no matching hunt case."
                        if not in_hunt
                        else "already referenced in hunts."
                    )
                ),
                relevance_score=score,
                severity=adv.severity,
                source_reliability=rel or "A",
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=adv.published_at,
                date_range_end=adv.collected_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "certin_advisory",
                        "entity_id": str(adv.id),
                        "label": f"{adv.advisory_id} — {adv.title[:120]}",
                        "source_name": "CERT-In",
                        "reference_url": adv.original_url,
                        "observed_at": adv.published_at.isoformat() if adv.published_at else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    f"Which internal assets run software listed in {adv.advisory_id}?",
                    "Are vendor patches or mitigations validated in production?",
                ],
                recommended_pivots=[
                    "Cross-reference listed CVEs with M27 Vulnerability Intelligence.",
                    "Open a hunt case seeded from this advisory to link telemetry.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE["certin_gov_advisory"],
                limitations=" ".join(lims)
                or "Advisory content remains a source_claim until verified.",
                signal_breakdown=brk,
            )
        )

    # 2. Threat Actors (threat_actor_apt)
    for actor in actors:
        dt = actor.last_seen_at or actor.updated_at
        fresh = _compute_freshness(dt, ref_now)
        text_blob = f"{actor.name} {actor.description or ''} {' '.join(actor.target_sectors or [])}"
        sectors = _extract_sectors(text_blob, list(actor.target_sectors or []))
        regions = _extract_regions(text_blob, list(actor.target_regions or []))
        gap = 16 if actor.activity_status == "active" else 8
        in_hunt = actor.name.lower() in hunt_titles_lower
        sev = "high" if actor.activity_status == "active" else "medium"
        score, conf, brk = _score_candidate(
            reliability="B",
            freshness=fresh,
            severity=sev,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=gap,
            novelty_penalty=8 if in_hunt else 0,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"threat_actor_apt:{actor.slug}",
                category="threat_actor_apt",
                title=f"Assess Threat Actor Activity: {actor.name}",
                why_suggested=(
                    f"{actor.actor_type} profile marked '{actor.activity_status}' "
                    f"(attribution confidence {actor.attribution_confidence}%)."
                ),
                relevance_score=score,
                severity=sev,
                source_reliability="B",
                confidence=min(conf, 90),
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=actor.first_seen_at,
                date_range_end=actor.last_seen_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "threat_actor",
                        "entity_id": str(actor.id),
                        "label": actor.name,
                        "source_name": "THREATNEX M24",
                        "reference_url": None,
                        "observed_at": actor.last_seen_at.isoformat()
                        if actor.last_seen_at
                        else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    f"What recent campaigns or CVEs corroborate {actor.name} targeting?",
                    "Do attribution claims rely on independent multi-source evidence?",
                ],
                recommended_pivots=[
                    "Review M24 Attribution Evidence Ledger for missing citations.",
                    "Pivot from linked MITRE techniques into hunt hypotheses.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE["threat_actor_apt"],
                limitations=(
                    "Attribution confidence is not certainty; confirm independent sourcing "
                    "before escalating as confirmed."
                ),
                signal_breakdown=brk,
            )
        )

    # 3. Malware families (malware_rat_loader / ransomware_extortion)
    for mw in malware_list:
        dt = mw.last_seen_at or mw.updated_at
        fresh = _compute_freshness(dt, ref_now)
        is_ransom = mw.malware_type == "ransomware"
        cat = "ransomware_extortion" if is_ransom else "malware_rat_loader"
        text_blob = f"{mw.name} {mw.malware_type} {mw.description or ''}"
        sectors = _extract_sectors(text_blob)
        regions = _extract_regions(text_blob)
        sev = "critical" if is_ransom and mw.activity_status == "active" else "high"
        score, conf, brk = _score_candidate(
            reliability="B",
            freshness=fresh,
            severity=sev,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=12,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"{cat}:{mw.slug}",
                category=cat,
                title=f"Analyze Malware Profile: {mw.name} ({mw.malware_type})",
                why_suggested=(
                    f"Tracked {mw.malware_type} family ({mw.activity_status}) "
                    "ready for behavioral/capability review and detection drafting."
                ),
                relevance_score=score,
                severity=sev,
                source_reliability="B",
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=mw.first_seen_at,
                date_range_end=mw.last_seen_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "malware",
                        "entity_id": str(mw.id),
                        "label": mw.name,
                        "source_name": "THREATNEX M25",
                        "reference_url": None,
                        "observed_at": mw.last_seen_at.isoformat() if mw.last_seen_at else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    f"Which delivery vectors and persistence mechanisms characterize {mw.name}?",
                    "Are YARA/Sigma rules drafted for observed behaviors?",
                ],
                recommended_pivots=[
                    "Check M25 references for associated IOCs and campaigns.",
                    "Export a capability brief using M36 Report Studio.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE[cat],
                limitations="No live sandbox execution performed; relies on local M25 records.",
                signal_breakdown=brk,
            )
        )

    # 4. Campaigns (campaign_intelligence)
    for camp in campaigns:
        dt = camp.last_observed_at or camp.updated_at
        fresh = _compute_freshness(dt, ref_now)
        text_blob = f"{camp.name} {camp.description or ''} {camp.objective or ''}"
        sectors = _extract_sectors(text_blob, list(camp.target_sectors or []))
        regions = _extract_regions(text_blob, list(camp.target_regions or []))
        in_hunt = camp.name.lower() in hunt_titles_lower
        sev = "high" if camp.status == "active" else "medium"
        score, conf, brk = _score_candidate(
            reliability="B",
            freshness=fresh,
            severity=sev,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=14 if not in_hunt else 6,
            novelty_penalty=10 if in_hunt else 0,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"campaign_intelligence:{camp.slug}",
                category="campaign_intelligence",
                title=f"Correlate Campaign: {camp.name}",
                why_suggested=(
                    f"Campaign '{camp.status}' with {len(camp.cve_ids or [])} referenced CVE(s) "
                    + ("and no active hunt case." if not in_hunt else "linked to existing hunt.")
                ),
                relevance_score=score,
                severity=sev,
                source_reliability="B",
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=camp.first_observed_at,
                date_range_end=camp.last_observed_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "campaign",
                        "entity_id": str(camp.id),
                        "label": camp.name,
                        "source_name": "THREATNEX M26",
                        "reference_url": None,
                        "observed_at": (
                            camp.last_observed_at.isoformat() if camp.last_observed_at else None
                        ),
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    f"Do timeline events in {camp.name} overlap with local IOC sightings?",
                    "Which MITRE ATT&CK techniques require hunting coverage?",
                ],
                recommended_pivots=[
                    "Seed a Hunting Room case to pivot from campaign CVEs.",
                    "Generate a Threat Campaign Correlation report draft.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE["campaign_intelligence"],
                limitations="Campaign windows reflect recorded local metadata only.",
                signal_breakdown=brk,
            )
        )

    # 5. Vulnerabilities (vulnerability_exploitation)
    for vuln in vulns:
        if not (vuln.is_kev or vuln.severity in ("critical", "high")):
            continue
        dt = vuln.published_at or vuln.last_modified_at or vuln.updated_at
        fresh = _compute_freshness(dt, ref_now)
        text_blob = f"{vuln.cve_id} {vuln.title} {vuln.description or ''}"
        sectors = _extract_sectors(text_blob)
        regions = _extract_regions(text_blob)
        sev = "critical" if vuln.is_kev else vuln.severity
        gap = 18 if vuln.remediation_status == "unpatched" else 10
        score, conf, brk = _score_candidate(
            reliability="A" if vuln.is_kev else "B",
            freshness=fresh,
            severity=sev,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=gap,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"vulnerability_exploitation:{vuln.cve_id.lower()}",
                category="vulnerability_exploitation",
                title=f"Prioritize {vuln.cve_id}: {vuln.title[:160]}",
                why_suggested=(
                    (
                        "Known Exploited Vulnerability (KEV) "
                        if vuln.is_kev
                        else f"{vuln.severity} CVE "
                    )
                    + f"with remediation status '{vuln.remediation_status}'."
                ),
                relevance_score=score,
                severity=sev,
                source_reliability="A" if vuln.is_kev else "B",
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=vuln.published_at,
                date_range_end=vuln.last_modified_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "vulnerability",
                        "entity_id": str(vuln.id),
                        "label": vuln.cve_id,
                        "source_name": vuln.source_name,
                        "reference_url": vuln.source_reference_url,
                        "observed_at": vuln.published_at.isoformat() if vuln.published_at else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    f"Are affected products vulnerable to {vuln.cve_id} in our environment?",
                    "Is exploitation actively observed in regional CERT-In advisories?",
                ],
                recommended_pivots=[
                    "Pivot from CVE to linked CERT-In advisories inside Hunting Room.",
                    "Confirm patch verification date before closing.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE["vulnerability_exploitation"],
                limitations=(
                    "CVSS score not scored in local record."
                    if vuln.cvss_score is None
                    else f"CVSS {vuln.cvss_score} sourced from {vuln.source_name}."
                ),
                signal_breakdown=brk,
            )
        )

    # 6. Unenriched / High-risk IOC infrastructure (ioc_infrastructure & threat_hunting_detection)
    unenriched_iocs = [i for i in iocs if i.id not in enriched_ioc_ids]
    if unenriched_iocs:
        sample = unenriched_iocs[:3]
        first = sample[0]
        risk = risk_by_ioc.get(first.id)
        fresh = _compute_freshness(first.last_seen_at or first.created_at, ref_now)
        gap = 18  # Clear evidence gap: missing M22 enrichment
        score, conf, brk = _score_candidate(
            reliability="C",
            freshness=fresh,
            severity=first.severity if first.severity != "unknown" else "medium",
            sectors=[],
            regions=[],
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=gap,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"ioc_infrastructure:{first.ioc_type}:{first.id}",
                category="ioc_infrastructure",
                title=f"Enrich & Pivot {len(unenriched_iocs)} Unenriched IOC(s)",
                why_suggested=(
                    f"{len(unenriched_iocs)} organization IOC(s) lack M22 passive enrichment "
                    f"(risk status: {risk.risk_band if risk else 'unknown'})."
                ),
                relevance_score=score,
                severity=first.severity if first.severity != "unknown" else "medium",
                source_reliability="C",
                confidence=min(conf, 75),
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=first.first_seen_at,
                date_range_end=first.last_seen_at,
                sectors=[],
                regions=[],
                trigger_entities=[
                    {
                        "entity_type": "ioc",
                        "entity_id": str(i.id),
                        "label": i.defanged_value,
                        "source_name": i.source_name,
                        "reference_url": i.source_reference_url,
                        "observed_at": i.last_seen_at.isoformat() if i.last_seen_at else None,
                        "defanged_value": i.defanged_value or _defang_text(i.normalized_value),
                    }
                    for i in sample
                ],
                suggested_questions=[
                    "Do these unenriched indicators resolve to shared ASN/hosting infrastructure?",
                    "Are any flagged indicators false positives or internal non-routable hosts?",
                ],
                recommended_pivots=[
                    "Run M22 passive enrichment (DNS/RDAP/ASN) before scoring risk.",
                    "Open primary IOC in Hunting Room to map infrastructure links.",
                ],
                recommended_template_key=CATEGORY_TO_TEMPLATE["ioc_infrastructure"],
                limitations="Missing enrichment is an evidence gap — never assume benign.",
                signal_breakdown=brk,
            )
        )

    # 7. Intelligence Items -> phishing / cloud_identity / sector_geography / strategic brief
    phishing_hits: list[IntelligenceItem] = []
    cloud_hits: list[IntelligenceItem] = []
    recent_reliable_items: list[IntelligenceItem] = []
    for it in items:
        dt = it.published_at or it.collected_at
        if dt is not None and (dt if dt.tzinfo else dt.replace(tzinfo=UTC)) < cutoff:
            continue
        rel = source_tier.get(it.source_id)
        low = f"{it.title} {it.summary or ''}".lower()
        if rel in ("A", "B", "C"):
            recent_reliable_items.append(it)
        if it.threat_type == "phishing" or any(
            k in low for k in ("phishing", "bec", "fraud", "upi")
        ):
            phishing_hits.append(it)
        if any(k in low for k in ("cloud", "iam", "oauth", "mfa", "identity", "entra", "sso")):
            cloud_hits.append(it)

    if phishing_hits:
        top = phishing_hits[0]
        rel = source_tier.get(top.source_id)
        fresh = _compute_freshness(top.published_at or top.collected_at, ref_now)
        text_blob = f"{top.title} {top.summary or ''}"
        sectors = _extract_sectors(text_blob)
        regions = _extract_regions(text_blob, [top.region] if top.region else [])
        score, conf, brk = _score_candidate(
            reliability=rel,
            freshness=fresh,
            severity=top.severity_hint,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=10,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"phishing_fraud_bec:{top.id}",
                category="phishing_fraud_bec",
                title=f"Review Phishing/Fraud Signal: {top.title[:170]}",
                why_suggested=(
                    f"{len(phishing_hits)} recent feed item(s) matched phishing/BEC/fraud signals."
                ),
                relevance_score=score,
                severity=top.severity_hint,
                source_reliability=rel,
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=top.published_at,
                date_range_end=top.collected_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "intel_item",
                        "entity_id": str(top.id),
                        "label": top.title[:160],
                        "source_name": top.source_name_snapshot,
                        "reference_url": top.canonical_url,
                        "observed_at": top.published_at.isoformat() if top.published_at else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    "What lure domains or sender infrastructure should be hunted locally?",
                    "Do user awareness advisories need updating for BFSI/UPI phishing lures?",
                ],
                recommended_pivots=["Inspect extracted IOCs in M16 Processing View."],
                recommended_template_key=CATEGORY_TO_TEMPLATE["phishing_fraud_bec"],
                limitations=(
                    "Based on automated feed classification; verify original source article."
                ),
                signal_breakdown=brk,
            )
        )

    if cloud_hits:
        top = cloud_hits[0]
        rel = source_tier.get(top.source_id)
        fresh = _compute_freshness(top.published_at or top.collected_at, ref_now)
        text_blob = f"{top.title} {top.summary or ''}"
        sectors = _extract_sectors(text_blob)
        regions = _extract_regions(text_blob, [top.region] if top.region else [])
        score, conf, brk = _score_candidate(
            reliability=rel,
            freshness=fresh,
            severity=top.severity_hint,
            sectors=sectors,
            regions=regions,
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=10,
        )
        _emit(
            CandidateRecommendation(
                dedup_key=f"cloud_identity:{top.id}",
                category="cloud_identity",
                title=f"Cloud & Identity Threat Check: {top.title[:160]}",
                why_suggested=(
                    f"{len(cloud_hits)} recent item(s) cite cloud, IAM, MFA, or OAuth abuse."
                ),
                relevance_score=score,
                severity=top.severity_hint,
                source_reliability=rel,
                confidence=conf,
                epistemic_label="hypothesis",
                data_freshness=fresh,
                date_range_start=top.published_at,
                date_range_end=top.collected_at,
                sectors=sectors,
                regions=regions,
                trigger_entities=[
                    {
                        "entity_type": "intel_item",
                        "entity_id": str(top.id),
                        "label": top.title[:160],
                        "source_name": top.source_name_snapshot,
                        "reference_url": top.canonical_url,
                        "observed_at": top.published_at.isoformat() if top.published_at else None,
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    "Are anomalous OAuth token grants or impossible-travel sign-ins monitored?",
                    "Which privileged cloud roles lack phishing-resistant MFA?",
                ],
                recommended_pivots=["Draft Cloud Threat Assessment in M36 Report Studio."],
                recommended_template_key=CATEGORY_TO_TEMPLATE["cloud_identity"],
                limitations=(
                    "Signal derived from feed title/summary keywords; validate source context."
                ),
                signal_breakdown=brk,
            )
        )

    if (f_sectors or f_regions) and (advisories or recent_reliable_items):
        matched = [
            it
            for it in recent_reliable_items
            if (f_sectors and set(_extract_sectors(f"{it.title} {it.summary or ''}")) & f_sectors)
            or (
                f_regions
                and set(_extract_regions(f"{it.title} {it.summary or ''}", [it.region])) & f_regions
            )
        ]
        if matched:
            top = matched[0]
            rel = source_tier.get(top.source_id)
            fresh = _compute_freshness(top.published_at or top.collected_at, ref_now)
            secs = sorted(f_sectors)
            regs = sorted(f_regions)
            score, conf, brk = _score_candidate(
                reliability=rel,
                freshness=fresh,
                severity=top.severity_hint,
                sectors=secs,
                regions=regs,
                focus_sectors=f_sectors,
                focus_regions=f_regions,
                evidence_gap_score=8,
            )
            _emit(
                CandidateRecommendation(
                    dedup_key="sector_geography:interest-digest",
                    category="sector_geography",
                    title="Sector & Regional Intelligence Digest (Matched Interests)",
                    why_suggested=(
                        f"{len(matched)} reliable item(s) match your configured "
                        f"sectors/regions ({', '.join(secs + regs)})."
                    ),
                    relevance_score=score,
                    severity=top.severity_hint,
                    source_reliability=rel,
                    confidence=conf,
                    epistemic_label="hypothesis",
                    data_freshness=fresh,
                    date_range_start=top.published_at,
                    date_range_end=top.collected_at,
                    sectors=secs,
                    regions=regs,
                    trigger_entities=[
                        {
                            "entity_type": "intel_item",
                            "entity_id": str(top.id),
                            "label": top.title[:160],
                            "source_name": top.source_name_snapshot,
                            "reference_url": top.canonical_url,
                            "observed_at": top.published_at.isoformat()
                            if top.published_at
                            else None,
                            "defanged_value": None,
                        }
                    ],
                    suggested_questions=[
                        "Which matched sector risks warrant immediate executive briefing?"
                    ],
                    recommended_pivots=["Compile Cyber Threat Landscape report in M36."],
                    recommended_template_key=CATEGORY_TO_TEMPLATE["sector_geography"],
                    limitations="Digest reflects only items currently ingested in THREATNEX.",
                    signal_breakdown=brk,
                )
            )

    if len(hunt_cases) == 0 and (advisories or campaigns or iocs):
        score, conf, brk = _score_candidate(
            reliability="B",
            freshness="fresh",
            severity="medium",
            sectors=[],
            regions=["india"] if advisories else [],
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=18,
        )
        _emit(
            CandidateRecommendation(
                dedup_key="threat_hunting_detection:first-hunt-gap",
                category="threat_hunting_detection",
                title="Initiate Hypothesis-Driven Hunt From Local Signals",
                why_suggested=(
                    "No hunt cases exist yet despite active advisories, campaigns, or IOCs."
                ),
                relevance_score=score,
                severity="medium",
                source_reliability="B",
                confidence=min(conf, 70),
                epistemic_label="hypothesis",
                data_freshness="unknown",
                date_range_start=None,
                date_range_end=None,
                sectors=[],
                regions=["india"] if advisories else [],
                trigger_entities=[
                    {
                        "entity_type": "certin_advisory" if advisories else "campaign",
                        "entity_id": str(advisories[0].id if advisories else campaigns[0].id)
                        if (advisories or campaigns)
                        else str(iocs[0].id),
                        "label": (
                            advisories[0].advisory_id
                            if advisories
                            else (campaigns[0].name if campaigns else iocs[0].defanged_value)
                        ),
                        "source_name": "THREATNEX Local Coverage",
                        "reference_url": None,
                        "observed_at": None,
                        "defanged_value": iocs[0].defanged_value
                        if not advisories and not campaigns
                        else None,
                    }
                ],
                suggested_questions=["Which single high-severity lead should anchor Hunt #1?"],
                recommended_pivots=["Launch Hunting Room case directly from this recommendation."],
                recommended_template_key=CATEGORY_TO_TEMPLATE["threat_hunting_detection"],
                limitations="Coverage-gap suggestion based on zero recorded hunt cases.",
                signal_breakdown=brk,
            )
        )

    if recent_reliable_items or advisories:
        score, conf, brk = _score_candidate(
            reliability="B",
            freshness="fresh" if recent_reliable_items else "unknown",
            severity="info",
            sectors=sorted(f_sectors),
            regions=sorted(f_regions) or (["india"] if advisories else []),
            focus_sectors=f_sectors,
            focus_regions=f_regions,
            evidence_gap_score=6,
        )
        first_ref = recent_reliable_items[0] if recent_reliable_items else None
        _emit(
            CandidateRecommendation(
                dedup_key=f"strategic_executive_brief:window-{window_days}d",
                category="strategic_executive_brief",
                title=f"Compile {window_days}-Day Strategic Executive Brief",
                why_suggested=(
                    f"{len(recent_reliable_items)} reliable (A–C) feed item(s) and "
                    f"{len(advisories)} CERT-In advisory record(s) available for synthesis."
                ),
                relevance_score=score,
                severity="info",
                source_reliability="B",
                confidence=min(conf, 75),
                epistemic_label="hypothesis",
                data_freshness="fresh" if recent_reliable_items else "unknown",
                date_range_start=cutoff,
                date_range_end=ref_now,
                sectors=sorted(f_sectors),
                regions=sorted(f_regions) or (["india"] if advisories else []),
                trigger_entities=[
                    {
                        "entity_type": "intel_item" if first_ref else "certin_advisory",
                        "entity_id": str(first_ref.id if first_ref else advisories[0].id),
                        "label": (
                            first_ref.title[:160] if first_ref else advisories[0].advisory_id
                        ),
                        "source_name": (first_ref.source_name_snapshot if first_ref else "CERT-In"),
                        "reference_url": (
                            first_ref.canonical_url if first_ref else advisories[0].original_url
                        ),
                        "observed_at": (
                            first_ref.published_at.isoformat()
                            if (first_ref and first_ref.published_at)
                            else None
                        ),
                        "defanged_value": None,
                    }
                ],
                suggested_questions=[
                    "What are the top three evidence-backed threats for leadership this cycle?"
                ],
                recommended_pivots=["Generate Daily/Weekly Brief draft in M36 Report Studio."],
                recommended_template_key=CATEGORY_TO_TEMPLATE["strategic_executive_brief"],
                limitations=(
                    "Brief is limited to currently ingested sources and verified local records."
                ),
                signal_breakdown=brk,
            )
        )

    candidates.sort(key=lambda c: (-c.relevance_score, -c.confidence, c.dedup_key))
    return candidates, scanned
