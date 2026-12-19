from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.db.models import (
    IOC,
    CertInAdvisory,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCReputationResult,
)

ASSESSMENT_VERSION = "m23.1"
MISSING_DATA_DISCLAIMER = (
    "Missing or unavailable evidence is unknown and does NOT prove the indicator is benign."
)

_M21_WARNING_WEIGHTS: dict[str, tuple[str, int]] = {
    "high_entropy_label": ("High-entropy domain label", 12),
    "dynamic_dns_suffix": ("Dynamic-DNS hosting suffix", 15),
    "dynamic_dns": ("Dynamic-DNS hosting suffix", 15),
    "idn_punycode": ("Punycode / IDN homoglyph indicator", 12),
    "non_standard_port": ("URL uses non-standard port", 6),
    "plaintext_http_url": ("URL uses plaintext HTTP", 6),
}

_M21_CONTEXT_WARNINGS: dict[str, str] = {
    "non_routable_ip": "Indicator is a non-routable/internal IP address (not external proof).",
    "placeholder_hash": "Indicator matches a known placeholder/empty test hash.",
    "empty_file_hash": "Indicator matches the hash of an empty file.",
}

_UNAVAILABLE_ENRICH_STATUSES: frozenset[str] = frozenset(
    {"no_data", "unsupported", "timeout", "rate_limited", "error", "ssrf_blocked"}
)


@dataclass(frozen=True)
class EvaluationOutput:
    assessment_version: str
    risk_band: str  # critical|high|medium|low|unknown
    risk_score: int | None
    confidence: int
    data_completeness: str  # complete|partial|insufficient
    epistemic_label: str
    signals: list[dict[str, object]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    missing_evidence_count: int = 0
    explanation_summary: str = ""


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _signal(
    *,
    code: str,
    label: str,
    direction: str,
    weight: int,
    evidence: str,
    source: str,
    epistemic_label: str,
) -> dict[str, object]:
    return {
        "code": code,
        "label": label,
        "direction": direction,
        "weight": weight,
        "evidence": evidence,
        "source": source,
        "epistemic_label": epistemic_label,
    }


def _parse_iso_datetime(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    cleaned = raw.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    return _as_utc(parsed)


def _extract_item_iocs(item: IntelligenceItem) -> set[str]:
    found: set[str] = set()
    extracted = item.extracted_iocs
    if not isinstance(extracted, dict):
        return found
    for values in extracted.values():
        if isinstance(values, list):
            for val in values:
                if isinstance(val, str) and val.strip():
                    found.add(val.strip().lower())
    return found


def evaluate_ioc_risk(
    *,
    ioc: IOC,
    intel_items: list[IntelligenceItem],
    certin_advisories: list[CertInAdvisory],
    enrichment_records: list[IOCEnrichmentRecord],
    reputation_results: list[IOCReputationResult],
    now: datetime | None = None,
) -> EvaluationOutput:
    """Deterministically compute an explainable, evidence-bounded risk assessment."""
    ref_now = _as_utc(now) or datetime.now(UTC)
    signals: list[dict[str, object]] = []
    limitations: list[str] = []
    missing_evidence_count = 0

    norm_val = (ioc.normalized_value or "").strip().lower()

    # 1. M19/M21 IOC & Classification Signals
    sightings = int(ioc.sighting_count or 1)
    if sightings >= 10:
        signals.append(
            _signal(
                code="repeated_sightings_high",
                label="High repeated sightings",
                direction="increase",
                weight=15,
                evidence=f"Recorded {sightings} sightings in organization IOC repository.",
                source="M19 iocs",
                epistemic_label="observed_fact",
            )
        )
    elif sightings >= 3:
        signals.append(
            _signal(
                code="repeated_sightings",
                label="Repeated sightings",
                direction="increase",
                weight=10,
                evidence=f"Recorded {sightings} sightings in organization IOC repository.",
                source="M19 iocs",
                epistemic_label="observed_fact",
            )
        )

    seen_warn_codes: set[str] = set()
    for w in ioc.validation_warnings or []:
        if not isinstance(w, dict):
            continue
        code = str(w.get("code") or "").strip().lower()
        if not code or code in seen_warn_codes:
            continue
        seen_warn_codes.add(code)
        if code in _M21_WARNING_WEIGHTS:
            label, weight = _M21_WARNING_WEIGHTS[code]
            signals.append(
                _signal(
                    code=f"m21_{code}",
                    label=label,
                    direction="increase",
                    weight=weight,
                    evidence=str(w.get("message") or label),
                    source="M21 classification",
                    epistemic_label="observed_fact",
                )
            )
        elif code in _M21_CONTEXT_WARNINGS:
            signals.append(
                _signal(
                    code=f"m21_{code}",
                    label=_M21_CONTEXT_WARNINGS[code],
                    direction="context",
                    weight=0,
                    evidence=str(w.get("message") or _M21_CONTEXT_WARNINGS[code]),
                    source="M21 classification",
                    epistemic_label="observed_fact",
                )
            )

    explicit_benign_status = ioc.status in ("benign", "false_positive")
    if explicit_benign_status:
        signals.append(
            _signal(
                code="analyst_confirmed_benign",
                label=f"Analyst marked status '{ioc.status}'",
                direction="decrease",
                weight=-35,
                evidence=(
                    f"Explicit analyst triage status is '{ioc.status}' "
                    "(never inferred from missing data)."
                ),
                source="M19 analyst triage",
                epistemic_label="analyst_assessment",
            )
        )

    # 2. Internal Intelligence & CERT-In Cross-Reference (M12/M13/M16)
    if norm_val:
        matched_items = [item for item in intel_items if norm_val in _extract_item_iocs(item)]
        if matched_items:
            weight = 30 if len(matched_items) >= 2 else 20
            sample_titles = ", ".join(it.title[:60] for it in matched_items[:2])
            signals.append(
                _signal(
                    code="internal_intel_match",
                    label="Matched in internal threat intelligence",
                    direction="increase",
                    weight=weight,
                    evidence=(
                        f"Found in {len(matched_items)} intelligence item(s): {sample_titles}."
                    ),
                    source="M12/M16 intelligence_items",
                    epistemic_label="source_claim",
                )
            )

        if len(norm_val) >= 6:
            matched_certin: list[CertInAdvisory] = []
            for adv in certin_advisories:
                haystack = " ".join(
                    [
                        adv.title or "",
                        adv.summary or "",
                        " ".join(str(x) for x in (adv.affected_software or [])),
                    ]
                ).lower()
                if norm_val in haystack:
                    matched_certin.append(adv)
            if matched_certin:
                high_sev = any(a.severity in ("critical", "high") for a in matched_certin)
                weight = 25 if high_sev else 15
                ids = ", ".join(a.advisory_id for a in matched_certin[:3])
                signals.append(
                    _signal(
                        code="certin_advisory_match",
                        label="Referenced in CERT-In advisory",
                        direction="increase",
                        weight=weight,
                        evidence=f"Referenced in {len(matched_certin)} advisory/advisories: {ids}.",
                        source="M13 certin_advisories",
                        epistemic_label="source_claim",
                    )
                )

    # 3. M22 Enrichment Signals (latest per provider)
    latest_enr: dict[str, IOCEnrichmentRecord] = {}
    sorted_enr = sorted(
        enrichment_records,
        key=lambda r: _as_utc(r.queried_at) or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    for rec in sorted_enr:
        if rec.provider not in latest_enr:
            latest_enr[rec.provider] = rec

    has_ok_enrichment = False
    if not latest_enr:
        missing_evidence_count += 1
        limitations.append(
            "No passive enrichment records exist yet for this IOC. " + MISSING_DATA_DISCLAIMER
        )
    else:
        for provider, rec in sorted(latest_enr.items()):
            if rec.status == "ok":
                has_ok_enrichment = True
                exp = _as_utc(rec.expires_at)
                if exp is not None and exp <= ref_now:
                    limitations.append(
                        f"Enrichment record from '{provider}' is stale; refresh recommended."
                    )
                if provider == "rdap" and isinstance(rec.normalized_data, dict):
                    reg_dt = _parse_iso_datetime(rec.normalized_data.get("registration_date"))
                    if reg_dt is not None:
                        age_days = (ref_now - reg_dt).days
                        if 0 <= age_days < 30:
                            signals.append(
                                _signal(
                                    code="rdap_recently_registered",
                                    label="Recently registered domain (<30 days)",
                                    direction="increase",
                                    weight=22,
                                    evidence=(
                                        f"RDAP registration date is {reg_dt.date().isoformat()} "
                                        f"({age_days} day(s) old)."
                                    ),
                                    source="M22 rdap",
                                    epistemic_label="source_claim",
                                )
                            )
            elif rec.status in _UNAVAILABLE_ENRICH_STATUSES:
                missing_evidence_count += 1
                limitations.append(
                    f"Enrichment provider '{provider}' returned '{rec.status}'. "
                    + MISSING_DATA_DISCLAIMER
                )

    # 4. Recorded Provider Reputation (latest per provider)
    latest_rep: dict[str, IOCReputationResult] = {}
    sorted_rep = sorted(
        reputation_results,
        key=lambda r: _as_utc(r.checked_at) or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    for rep in sorted_rep:
        if rep.provider not in latest_rep:
            latest_rep[rep.provider] = rep

    has_directional_rep = False
    for provider, rep in sorted(latest_rep.items()):
        exp = _as_utc(rep.expires_at)
        is_stale = exp is not None and exp <= ref_now
        stale_mult = 0.6 if is_stale else 1.0
        if is_stale:
            limitations.append(f"Reputation verdict from '{provider}' is stale (weighted at 60%).")
        conf = max(0, min(100, int(rep.confidence)))
        if rep.verdict == "malicious":
            has_directional_rep = True
            weight = max(15, min(50, round(45 * (conf / 100.0) * stale_mult)))
            signals.append(
                _signal(
                    code=f"rep_malicious_{provider}",
                    label=f"Provider verdict: malicious ({provider})",
                    direction="increase",
                    weight=weight,
                    evidence=(
                        rep.evidence_summary or f"Recorded malicious verdict (confidence {conf}%)."
                    ),
                    source=f"M23 {provider}",
                    epistemic_label=rep.epistemic_label,
                )
            )
        elif rep.verdict == "suspicious":
            has_directional_rep = True
            weight = max(8, min(30, round(25 * (conf / 100.0) * stale_mult)))
            signals.append(
                _signal(
                    code=f"rep_suspicious_{provider}",
                    label=f"Provider verdict: suspicious ({provider})",
                    direction="increase",
                    weight=weight,
                    evidence=(
                        rep.evidence_summary or f"Recorded suspicious verdict (confidence {conf}%)."
                    ),
                    source=f"M23 {provider}",
                    epistemic_label=rep.epistemic_label,
                )
            )
        elif rep.verdict == "benign":
            has_directional_rep = True
            weight = -max(10, min(35, round(30 * (conf / 100.0) * stale_mult)))
            signals.append(
                _signal(
                    code=f"rep_benign_{provider}",
                    label=f"Explicit benign verdict ({provider})",
                    direction="decrease",
                    weight=weight,
                    evidence=(
                        rep.evidence_summary
                        or f"Explicitly recorded benign verdict (confidence {conf}%)."
                    ),
                    source=f"M23 {provider}",
                    epistemic_label=rep.epistemic_label,
                )
            )
        else:
            missing_evidence_count += 1
            limitations.append(
                f"Reputation provider '{provider}' reported '{rep.verdict}'. "
                + MISSING_DATA_DISCLAIMER
            )

    directional = [s for s in signals if s["direction"] in ("increase", "decrease")]
    if not directional:
        if not any(MISSING_DATA_DISCLAIMER in lim for lim in limitations):
            limitations.append(MISSING_DATA_DISCLAIMER)
        conf_val = 20 if signals else 10
        return EvaluationOutput(
            assessment_version=ASSESSMENT_VERSION,
            risk_band="unknown",
            risk_score=None,
            confidence=conf_val,
            data_completeness="insufficient",
            epistemic_label="hypothesis",
            signals=signals,
            limitations=limitations,
            missing_evidence_count=missing_evidence_count,
            explanation_summary=(
                "Insufficient directional evidence to assign a numeric risk score. "
                + MISSING_DATA_DISCLAIMER
            ),
        )

    total_delta = sum(int(s["weight"]) for s in directional)  # type: ignore[arg-type]
    score = max(0, min(100, 15 + total_delta))
    if score >= 80:
        band = "critical"
    elif score >= 60:
        band = "high"
    elif score >= 35:
        band = "medium"
    else:
        band = "low"

    completeness = (
        "complete" if len(directional) >= 3 and missing_evidence_count == 0 else "partial"
    )
    raw_conf = (
        25
        + 12 * len(directional)
        + (10 if has_directional_rep else 0)
        + (8 if has_ok_enrichment else 0)
        - 6 * min(missing_evidence_count, 4)
    )
    confidence = max(15, min(90, raw_conf))

    has_increase = any(s["direction"] == "increase" for s in directional)
    epistemic = (
        "analyst_assessment" if explicit_benign_status and not has_increase else "hypothesis"
    )
    explanation = (
        f"Risk band '{band}' (score {score}/100, confidence {confidence}% — not certainty) "
        f"synthesized from {len(directional)} directional evidence signal(s); "
        f"{missing_evidence_count} missing/unavailable evidence gap(s)."
    )
    if missing_evidence_count > 0 and not any(
        MISSING_DATA_DISCLAIMER in lim for lim in limitations
    ):
        limitations.append(MISSING_DATA_DISCLAIMER)

    return EvaluationOutput(
        assessment_version=ASSESSMENT_VERSION,
        risk_band=band,
        risk_score=score,
        confidence=confidence,
        data_completeness=completeness,
        epistemic_label=epistemic,
        signals=signals,
        limitations=limitations,
        missing_evidence_count=missing_evidence_count,
        explanation_summary=explanation,
    )
