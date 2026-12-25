from __future__ import annotations

import re
from typing import Any

AI_DRAFT_BANNER = "AI Draft — Needs Analyst Review"
NOT_ESTABLISHED_JUDGEMENT = "Not Established / Insufficient Evidence"
ATTRIBUTION_CAVEAT = (
    "Attribution Guardrail: IP geolocation, hosting country, or a mere mention of India "
    "does NOT establish threat actor nationality, campaign attribution, or confirmed targeting."
)

P2_NEIGHBOURS: tuple[str, ...] = (
    "Pakistan",
    "China",
    "Bangladesh",
    "Nepal",
    "Bhutan",
    "Sri Lanka",
    "Myanmar",
    "Afghanistan",
    "Maldives",
)

_SECTOR_KEYWORDS: dict[str, tuple[str, ...]] = {
    "government/defence": ("government", "ministry", "defence", "defense", "military", "gov.in"),
    "critical infrastructure": ("critical infrastructure", "scada", "ics", "ot ", "water", "port"),
    "BFSI": ("bank", "bfsi", "financial", "payment", "upi", "rbi", "insurance"),
    "telecom/IT": ("telecom", "isp", "5g", "it services", "software", "cloud", "saas"),
    "energy/power/transport": ("energy", "power", "grid", "aviation", "railway", "transport"),
    "healthcare/education": ("hospital", "healthcare", "medical", "university", "education"),
}

_ADVISORY_RE = re.compile(r"\b(?:CIVN|CIAD|CERT-In)-\d{4}-\d{2,6}\b|\bCVE-\d{4}-\d{4,7}\b", re.I)


def _match_india_relevance(
    *,
    text: str,
    citations: list[dict[str, object]],
    source_entity_type: str,
) -> dict[str, object]:
    lower = text.lower()
    has_india_word = bool(re.search(r"\bindia\b|\bindian\b|\bcert-in\b|\bgov\.in\b", lower))
    is_certin_source = source_entity_type == "certin_advisory" or any(
        "cert-in" in str(c.get("source_name") or "").lower() for c in citations
    )
    matched_neighbours = [
        country
        for country in P2_NEIGHBOURS
        if re.search(rf"\b{re.escape(country.lower())}\b", lower)
    ]
    matched_sectors = [
        sector
        for sector, keywords in _SECTOR_KEYWORDS.items()
        if any(kw in lower for kw in keywords)
    ]
    advisory_refs = sorted({m.group(0).upper() for m in _ADVISORY_RE.finditer(text)})

    # Explicit targeting vs geolocation-only guardrails
    explicit_confirmed = bool(
        re.search(
            r"\b(?:confirmed targeting of india|actively targeting indian|confirmed india target)",
            lower,
        )
    )
    reported_target = bool(
        re.search(
            r"\b(?:targets? india|targeting india|reportedly targeted indian|aimed at india)",
            lower,
        )
    )
    geo_only_mention = bool(
        re.search(
            r"\b(?:ip geolocat|hosted in india|indian ip|server in india|asn in india)",
            lower,
        )
    )

    if explicit_confirmed and len(citations) >= 2 and not geo_only_mention:
        geo_tier = "P1_INDIA"
        relevance_status = "confirmed_targeting"
        primary_country = "India"
        summary = "Multiple grounded sources confirm targeting of India-linked entities."
    elif (reported_target or is_certin_source) and (has_india_word or is_certin_source):
        geo_tier = "P1_INDIA"
        relevance_status = "reported_targeting"
        primary_country = "India"
        summary = (
            "Reported India relevance or CERT-In advisory context; "
            "independent corroboration recommended before confirming targeting."
        )
    elif has_india_word and geo_only_mention:
        geo_tier = "P1_INDIA"
        relevance_status = "unknown_insufficient_evidence"
        primary_country = "Not Established"
        summary = (
            "India appears in IP/hosting geolocation metadata only. "
            "Geolocation alone does NOT confirm targeting or threat actor nationality."
        )
    elif matched_neighbours:
        geo_tier = "P2_NEIGHBOURS"
        relevance_status = (
            "observed_regional_activity" if not has_india_word else "potential_spillover"
        )
        primary_country = matched_neighbours[0]
        summary = (
            f"Regional activity referencing {', '.join(matched_neighbours)}; "
            "monitor for potential spillover into India."
        )
    elif has_india_word:
        geo_tier = "P1_INDIA"
        relevance_status = "potential_spillover"
        primary_country = "India"
        summary = (
            "India is mentioned in context without verified targeting telemetry; "
            "treat as potential spillover pending corroboration."
        )
    elif text.strip():
        geo_tier = "P3_GLOBAL"
        relevance_status = "general_global_relevance"
        primary_country = "Global / Unspecified"
        summary = "Global threat context with no established India-specific targeting evidence."
    else:
        geo_tier = "P3_GLOBAL"
        relevance_status = "unknown_insufficient_evidence"
        primary_country = "Not Established"
        summary = "Insufficient evidence to classify regional or India-specific relevance."

    return {
        "geo_tier": geo_tier,
        "relevance_status": relevance_status,
        "primary_affected_country": primary_country,
        "other_affected_countries": matched_neighbours,
        "affected_sectors": matched_sectors,
        "cert_in_or_advisory_refs": advisory_refs[:15],
        "assessment_summary": summary,
        "attribution_caveat": ATTRIBUTION_CAVEAT,
    }


def build_cti_assessment(
    *,
    text: str,
    evidence_grounded: dict[str, Any],
    citations: list[dict[str, object]],
    source_entity_type: str = "none",
) -> dict[str, object]:
    """Build deterministic v1.2.4 CTIAssessmentOutput from v1.2.3 evidence bundle."""
    facts = list(evidence_grounded.get("verified_facts") or [])
    assessments = list(evidence_grounded.get("assessments") or [])
    hypotheses = list(evidence_grounded.get("hypotheses") or [])
    alternatives = list(evidence_grounded.get("alternative_explanations") or [])
    gaps = list(evidence_grounded.get("intelligence_gaps") or [])
    unsupported = list(evidence_grounded.get("unsupported_claims") or [])
    base_conf = evidence_grounded.get("confidence") or {}
    conf_level = str(base_conf.get("level") or "low")
    if conf_level not in ("high", "medium", "low"):
        conf_level = "low"
    conf_rationale = str(
        base_conf.get("rationale") or "Insufficient grounded evidence for higher confidence."
    )

    india_rel = _match_india_relevance(
        text=text,
        citations=citations,
        source_entity_type=source_entity_type,
    )

    has_backing = bool(facts or citations or evidence_grounded.get("source_reported_claims"))
    if not has_backing:
        key_judgement = NOT_ESTABLISHED_JUDGEMENT
        if not gaps:
            gaps.append(
                "Missing grounded source records, observation timestamps, and indicator telemetry."
            )
    elif unsupported:
        key_judgement = (
            f"{NOT_ESTABLISHED_JUDGEMENT} — {len(unsupported)} unsupported claim(s) flagged; "
            "analyst review required before issuing an analytical judgement."
        )
    else:
        key_judgement = (
            f"Based on {len(citations)} grounded source(s) and {len(facts)} fact(s), "
            f"relevance is classified as {india_rel['geo_tier']} "
            f"({india_rel['relevance_status']}). Analyst verification required."
        )

    supporting_refs = [
        {
            "ref": f"S{idx + 1}",
            "label": str(c.get("label") or c.get("source_name") or "Record"),
            "source_name": str(c.get("source_name") or "Source"),
            "observed_at": c.get("observed_at"),
        }
        for idx, c in enumerate(citations)
    ]

    gap_note = (
        f"{len(gaps)} intelligence gap(s) remain open."
        if gaps
        else "No major gaps flagged from supplied context."
    )

    return {
        "banner": AI_DRAFT_BANNER,
        "key_judgement": key_judgement,
        "supporting_evidence_refs": supporting_refs,
        "confidence": {
            "level": conf_level,
            "rationale": conf_rationale,
            "gap_note": gap_note,
        },
        "facts": facts,
        "assessments": assessments,
        "hypotheses": hypotheses,
        "alternative_explanations": alternatives,
        "intelligence_gaps": gaps,
        "india_relevance": india_rel,
    }
