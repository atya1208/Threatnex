from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC, IOCReputationResult, IOCRiskAssessment, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.risk_assessment.engine import MISSING_DATA_DISCLAIMER
from app.modules.risk_assessment.schemas import (
    EvaluateRiskRequest,
    IOCRiskDetailResponse,
    RecordReputationRequest,
    ReputationResultResponse,
    RiskAssessmentResponse,
    RiskSignalItem,
    RiskSummaryResponse,
)
from app.modules.risk_assessment.service import (
    compute_risk_summary,
    evaluate_and_persist_risk,
    is_reputation_stale,
    record_reputation,
)
from app.modules.security.ssrf import SSRFBlockedError
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/risk-assessment", tags=["Reputation & Risk Assessment"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _get_org_ioc(db: Session, org_id: UUID, ioc_id: UUID) -> IOC:
    row = db.execute(
        select(IOC).where(IOC.id == ioc_id).where(IOC.organization_id == org_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found in your organization.",
        )
    return row


def _to_rep_response(
    row: IOCReputationResult,
    *,
    now: datetime | None = None,
) -> ReputationResultResponse:
    return ReputationResultResponse(
        id=str(row.id),
        ioc_id=str(row.ioc_id),
        provider=row.provider,  # type: ignore[arg-type]
        verdict=row.verdict,  # type: ignore[arg-type]
        provider_score=row.provider_score,
        confidence=int(row.confidence),
        source_reference_url=row.source_reference_url,
        evidence_summary=row.evidence_summary,
        raw_signals=dict(row.raw_signals or {}),
        limitations=row.limitations,
        epistemic_label=row.epistemic_label,
        checked_at=row.checked_at.isoformat(),
        expires_at=row.expires_at.isoformat() if row.expires_at else None,
        is_stale=is_reputation_stale(row, now=now),
    )


def _to_assessment_response(row: IOCRiskAssessment) -> RiskAssessmentResponse:
    return RiskAssessmentResponse(
        id=str(row.id),
        ioc_id=str(row.ioc_id),
        assessment_version=row.assessment_version,
        risk_band=row.risk_band,  # type: ignore[arg-type]
        risk_score=row.risk_score,
        confidence=int(row.confidence),
        data_completeness=row.data_completeness,  # type: ignore[arg-type]
        epistemic_label=row.epistemic_label,
        signals=[RiskSignalItem(**s) for s in (row.signals or []) if isinstance(s, dict)],  # type: ignore[arg-type]
        limitations=[str(x) for x in (row.limitations or [])],
        missing_evidence_count=int(row.missing_evidence_count),
        explanation_summary=row.explanation_summary,
        assessed_at=row.assessed_at.isoformat(),
    )


@router.post(
    "/iocs/{ioc_id}/reputation",
    response_model=ReputationResultResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_ioc_reputation(
    ioc_id: UUID,
    payload: RecordReputationRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReputationResultResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc = _get_org_ioc(db, user.organization_id, ioc_id)
    try:
        row = record_reputation(
            db,
            ioc=ioc,
            actor_org_id=user.organization_id,
            actor_user_id=user.id,
            payload=payload,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid source_reference_url: {exc}",
        ) from None
    return _to_rep_response(row)


@router.post("/iocs/{ioc_id}/evaluate", response_model=RiskAssessmentResponse)
def post_evaluate_ioc_risk(
    ioc_id: UUID,
    _payload: EvaluateRiskRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RiskAssessmentResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc = _get_org_ioc(db, user.organization_id, ioc_id)
    assessment = evaluate_and_persist_risk(
        db,
        ioc=ioc,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return _to_assessment_response(assessment)


@router.get("/iocs/{ioc_id}", response_model=IOCRiskDetailResponse)
def get_ioc_risk_detail(
    ioc_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCRiskDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc = _get_org_ioc(db, user.organization_id, ioc_id)
    assessments = list(
        db.execute(
            select(IOCRiskAssessment)
            .where(IOCRiskAssessment.organization_id == user.organization_id)
            .where(IOCRiskAssessment.ioc_id == ioc.id)
            .order_by(IOCRiskAssessment.assessed_at.desc(), IOCRiskAssessment.id.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )
    rep_rows = list(
        db.execute(
            select(IOCReputationResult)
            .where(IOCReputationResult.organization_id == user.organization_id)
            .where(IOCReputationResult.ioc_id == ioc.id)
            .order_by(IOCReputationResult.checked_at.desc(), IOCReputationResult.id.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    now = datetime.now(UTC)
    history = [_to_assessment_response(a) for a in assessments]
    return IOCRiskDetailResponse(
        ioc_id=str(ioc.id),
        ioc_type=ioc.ioc_type,
        defanged_value=ioc.defanged_value,
        latest_assessment=history[0] if history else None,
        assessment_history=history,
        reputation_results=[_to_rep_response(r, now=now) for r in rep_rows],
        data_limitations_notice=MISSING_DATA_DISCLAIMER,
    )


@router.get("/summary", response_model=RiskSummaryResponse)
def get_risk_summary(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RiskSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    iocs = list(
        db.execute(select(IOC).where(IOC.organization_id == user.organization_id)).scalars().all()
    )
    assessments = list(
        db.execute(
            select(IOCRiskAssessment).where(
                IOCRiskAssessment.organization_id == user.organization_id
            )
        )
        .scalars()
        .all()
    )
    return RiskSummaryResponse(**compute_risk_summary(iocs=iocs, assessments=assessments))  # type: ignore[arg-type]
