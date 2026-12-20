from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import TopicRecommendation, TopicRecommendationDecision, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.recommendations.engine import ENGINE_VERSION
from app.modules.recommendations.schemas import (
    ConvertToHuntRequest,
    ConvertToHuntResponse,
    ConvertToReportRequest,
    ConvertToReportResponse,
    DecisionStateFilter,
    Freshness,
    GenerateRecommendationsRequest,
    GenerateRecommendationsResponse,
    RecommendationCategory,
    RecommendationDecisionRequest,
    RecommendationListResponse,
    RecommendationResponse,
    ReliabilityTier,
    Severity,
)
from app.modules.recommendations.service import (
    compute_facets,
    convert_to_hunt,
    convert_to_report,
    generate_and_persist,
    record_triage_decision,
    serialize_recommendation,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/recommendations", tags=["Topic Recommender"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _get_rec(db: Session, org_id: UUID, rec_id: UUID) -> TopicRecommendation:
    row = db.execute(
        select(TopicRecommendation)
        .where(TopicRecommendation.id == rec_id)
        .where(TopicRecommendation.organization_id == org_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Recommendation not found.")
    return row


@router.post("/generate", response_model=GenerateRecommendationsResponse)
def post_generate(
    payload: GenerateRecommendationsRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> GenerateRecommendationsResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    scanned, created, updated, items = generate_and_persist(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        window_days=payload.window_days,
        focus_sectors=payload.focus_sectors,
        focus_regions=payload.focus_regions,
    )
    return GenerateRecommendationsResponse(
        engine_version=ENGINE_VERSION,
        window_days=payload.window_days,
        scanned_records=scanned,
        created_count=created,
        updated_count=updated,
        total_emitted=len(items),
        items=items,
    )


@router.get("", response_model=RecommendationListResponse)
def list_recommendations(
    category: RecommendationCategory | None = Query(default=None),  # noqa: B008
    sector: str | None = Query(default=None, max_length=48),
    region: str | None = Query(default=None, max_length=48),
    severity: Severity | None = Query(default=None),  # noqa: B008
    source_reliability: ReliabilityTier | None = Query(default=None),  # noqa: B008
    min_confidence: int | None = Query(default=None, ge=0, le=90),
    data_freshness: Freshness | None = Query(default=None),  # noqa: B008
    decision_state: DecisionStateFilter = Query(default="all"),  # noqa: B008
    window_days: int | None = Query(default=None, ge=1, le=365),
    search: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="relevance_desc", max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RecommendationListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_rows = list(
        db.execute(
            select(TopicRecommendation)
            .where(TopicRecommendation.organization_id == org_id)
            .order_by(
                TopicRecommendation.relevance_score.desc(),
                TopicRecommendation.confidence.desc(),
            )
        )
        .scalars()
        .all()
    )
    dec_rows = list(
        db.execute(
            select(TopicRecommendationDecision).where(
                TopicRecommendationDecision.organization_id == org_id
            )
        )
        .scalars()
        .all()
    )
    dec_by_rec = {d.recommendation_id: d for d in dec_rows}
    facets = compute_facets(all_rows, dec_by_rec)

    sec_q = sector.strip().lower() if sector else None
    reg_q = region.strip().lower() if region else None
    q = search.strip().lower() if search else None
    cutoff = datetime.now(UTC) - timedelta(days=window_days) if window_days is not None else None

    filtered: list[TopicRecommendation] = []
    for r in all_rows:
        dec = dec_by_rec.get(r.id)
        d_state = dec.decision if dec is not None else "new"
        if category and r.category != category:
            continue
        if sec_q and sec_q not in {s.lower() for s in (r.sectors or [])}:
            continue
        if reg_q and reg_q not in {x.lower() for x in (r.regions or [])}:
            continue
        if severity and r.severity != severity:
            continue
        if source_reliability and r.source_reliability != source_reliability:
            continue
        if min_confidence is not None and int(r.confidence) < min_confidence:
            continue
        if data_freshness and r.data_freshness != data_freshness:
            continue
        if decision_state == "active":
            if d_state in ("dismissed", "converted_to_hunt", "converted_to_report"):
                continue
        elif decision_state != "all" and d_state != decision_state:
            continue
        if cutoff is not None:
            ts = r.generated_at if r.generated_at.tzinfo else r.generated_at.replace(tzinfo=UTC)
            if ts < cutoff:
                continue
        if q and q not in f"{r.title} {r.why_suggested} {r.category}".lower():
            continue
        filtered.append(r)

    if sort == "confidence_desc":
        filtered.sort(key=lambda r: (-int(r.confidence), -int(r.relevance_score)))
    elif sort == "newest":
        filtered.sort(key=lambda r: r.generated_at, reverse=True)
    else:
        filtered.sort(key=lambda r: (-int(r.relevance_score), -int(r.confidence)))

    page = filtered[offset : offset + limit]
    return RecommendationListResponse(
        items=[serialize_recommendation(r, dec_by_rec.get(r.id)) for r in page],
        total=len(filtered),
        limit=limit,
        offset=offset,
        facets=facets,
    )


@router.get("/{rec_id}", response_model=RecommendationResponse)
def get_recommendation_detail(
    rec_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RecommendationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rec = _get_rec(db, user.organization_id, rec_id)
    dec = db.execute(
        select(TopicRecommendationDecision)
        .where(TopicRecommendationDecision.organization_id == user.organization_id)
        .where(TopicRecommendationDecision.recommendation_id == rec.id)
    ).scalar_one_or_none()
    return serialize_recommendation(rec, dec)


@router.post("/{rec_id}/decision", response_model=RecommendationResponse)
def post_decision(
    rec_id: UUID,
    payload: RecommendationDecisionRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RecommendationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rec = _get_rec(db, user.organization_id, rec_id)
    dec = record_triage_decision(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        rec=rec,
        decision=payload.decision,
        note=payload.note,
    )
    return serialize_recommendation(rec, dec)


@router.post("/{rec_id}/convert-to-hunt", response_model=ConvertToHuntResponse)
def post_convert_to_hunt(
    rec_id: UUID,
    payload: ConvertToHuntRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ConvertToHuntResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rec = _get_rec(db, user.organization_id, rec_id)
    dec, case_id, case_code = convert_to_hunt(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        rec=rec,
        title_override=payload.title,
        note=payload.note,
    )
    return ConvertToHuntResponse(
        recommendation=serialize_recommendation(rec, dec),
        hunt_case_id=str(case_id),
        case_code=case_code,
    )


@router.post("/{rec_id}/convert-to-report", response_model=ConvertToReportResponse)
def post_convert_to_report(
    rec_id: UUID,
    payload: ConvertToReportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ConvertToReportResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rec = _get_rec(db, user.organization_id, rec_id)
    dec, report_id, report_number = convert_to_report(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        rec=rec,
        title_override=payload.title,
        note=payload.note,
    )
    return ConvertToReportResponse(
        recommendation=serialize_recommendation(rec, dec),
        report_id=str(report_id),
        report_number=report_number,
    )
