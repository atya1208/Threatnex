from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    CertInAdvisory,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCReputationResult,
    IOCRiskAssessment,
)
from app.modules.risk_assessment.engine import evaluate_ioc_risk
from app.modules.risk_assessment.schemas import RecordReputationRequest
from app.modules.security.ssrf import validate_outbound_url
from app.modules.users.audit import record_audit_event


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def is_reputation_stale(row: IOCReputationResult, *, now: datetime | None = None) -> bool:
    exp = _as_utc(row.expires_at)
    if exp is None:
        return False
    return exp <= (_as_utc(now) or datetime.now(UTC))


def record_reputation(
    db: Session,
    *,
    ioc: IOC,
    actor_org_id: UUID,
    actor_user_id: UUID | None,
    payload: RecordReputationRequest,
) -> IOCReputationResult:
    cleaned_url: str | None = None
    if payload.source_reference_url and payload.source_reference_url.strip():
        validated = validate_outbound_url(
            payload.source_reference_url.strip(),
            resolve_dns=False,
        )
        cleaned_url = validated.url

    now = datetime.now(UTC)
    expires_at = now + timedelta(hours=payload.ttl_hours) if payload.ttl_hours is not None else None
    row = IOCReputationResult(
        organization_id=actor_org_id,
        ioc_id=ioc.id,
        recorded_by_user_id=actor_user_id,
        provider=payload.provider,
        verdict=payload.verdict,
        provider_score=payload.provider_score,
        confidence=payload.confidence,
        source_reference_url=cleaned_url,
        evidence_summary=payload.evidence_summary.strip() if payload.evidence_summary else None,
        raw_signals=dict(payload.raw_signals or {}),
        limitations=payload.limitations.strip() if payload.limitations else None,
        epistemic_label=payload.epistemic_label,
        checked_at=now,
        expires_at=expires_at,
    )
    db.add(row)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="risk.reputation_recorded",
        target_type="ioc",
        target_id=str(ioc.id),
        details={
            "provider": payload.provider,
            "verdict": payload.verdict,
            "provider_score": payload.provider_score,
            "confidence": payload.confidence,
        },
    )
    db.commit()
    return row


def evaluate_and_persist_risk(
    db: Session,
    *,
    ioc: IOC,
    actor_org_id: UUID,
    actor_user_id: UUID | None,
) -> IOCRiskAssessment:
    visible_items = or_(
        IntelligenceItem.organization_id.is_(None),
        IntelligenceItem.organization_id == actor_org_id,
    )
    intel_items = list(db.execute(select(IntelligenceItem).where(visible_items)).scalars().all())
    visible_certin = or_(
        CertInAdvisory.organization_id.is_(None),
        CertInAdvisory.organization_id == actor_org_id,
    )
    certin_rows = list(db.execute(select(CertInAdvisory).where(visible_certin)).scalars().all())
    enr_rows = list(
        db.execute(
            select(IOCEnrichmentRecord)
            .where(IOCEnrichmentRecord.organization_id == actor_org_id)
            .where(IOCEnrichmentRecord.ioc_id == ioc.id)
        )
        .scalars()
        .all()
    )
    rep_rows = list(
        db.execute(
            select(IOCReputationResult)
            .where(IOCReputationResult.organization_id == actor_org_id)
            .where(IOCReputationResult.ioc_id == ioc.id)
        )
        .scalars()
        .all()
    )

    now = datetime.now(UTC)
    result = evaluate_ioc_risk(
        ioc=ioc,
        intel_items=intel_items,
        certin_advisories=certin_rows,
        enrichment_records=enr_rows,
        reputation_results=rep_rows,
        now=now,
    )
    assessment = IOCRiskAssessment(
        organization_id=actor_org_id,
        ioc_id=ioc.id,
        assessed_by_user_id=actor_user_id,
        assessment_version=result.assessment_version,
        risk_band=result.risk_band,
        risk_score=result.risk_score,
        confidence=result.confidence,
        data_completeness=result.data_completeness,
        epistemic_label=result.epistemic_label,
        signals=result.signals,
        limitations=result.limitations,
        missing_evidence_count=result.missing_evidence_count,
        explanation_summary=result.explanation_summary,
        assessed_at=now,
    )
    db.add(assessment)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="risk.assessment_evaluated",
        target_type="ioc",
        target_id=str(ioc.id),
        details={
            "assessment_version": result.assessment_version,
            "risk_band": result.risk_band,
            "risk_score": result.risk_score,
            "confidence": result.confidence,
            "data_completeness": result.data_completeness,
            "missing_evidence_count": result.missing_evidence_count,
        },
    )
    db.commit()
    return assessment


def compute_risk_summary(
    *,
    iocs: list[IOC],
    assessments: list[IOCRiskAssessment],
) -> dict[str, object]:
    latest_by_ioc: dict[UUID, IOCRiskAssessment] = {}
    sorted_rows = sorted(
        assessments,
        key=lambda r: _as_utc(r.assessed_at) or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    for row in sorted_rows:
        if row.ioc_id not in latest_by_ioc:
            latest_by_ioc[row.ioc_id] = row

    by_band = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    by_completeness = {"complete": 0, "partial": 0, "insufficient": 0}
    valid_ids = {ioc.id for ioc in iocs}
    assessed = 0
    for ioc_id, row in latest_by_ioc.items():
        if ioc_id not in valid_ids:
            continue
        assessed += 1
        if row.risk_band in by_band:
            by_band[row.risk_band] += 1
        if row.data_completeness in by_completeness:
            by_completeness[row.data_completeness] += 1

    total = len(iocs)
    return {
        "total_iocs": total,
        "assessed_iocs": assessed,
        "unassessed_iocs": max(0, total - assessed),
        "by_risk_band": by_band,
        "by_data_completeness": by_completeness,
    }
