from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    CorrelationRun,
    IntelligenceCorrelation,
    IntelligenceItem,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.correlation.schemas import (
    CorrelatedItemSummary,
    CorrelationListResponse,
    CorrelationResponse,
    CorrelationReviewRequest,
    CorrelationRunListResponse,
    CorrelationRunRequest,
    CorrelationRunResponse,
    RelationType,
    ReviewStatus,
)
from app.modules.correlation.service import run_correlation_job
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, Role, require_permission

router = APIRouter(prefix="/correlations", tags=["Deduplication & Correlation"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _item_summary(item: IntelligenceItem) -> CorrelatedItemSummary:
    return CorrelatedItemSummary(
        id=str(item.id),
        organization_id=str(item.organization_id) if item.organization_id else None,
        scope="shared" if item.organization_id is None else "org",
        source_name_snapshot=item.source_name_snapshot,
        canonical_url=item.canonical_url,
        title=item.title,
        published_at=item.published_at.isoformat() if item.published_at else None,
        collected_at=item.collected_at.isoformat(),
        epistemic_label=item.epistemic_label,
    )


def _to_response(
    corr: IntelligenceCorrelation,
    items_by_id: dict[UUID, IntelligenceItem],
) -> CorrelationResponse:
    return CorrelationResponse(
        id=str(corr.id),
        organization_id=str(corr.organization_id) if corr.organization_id else None,
        scope="shared" if corr.organization_id is None else "org",
        left_item=_item_summary(items_by_id[corr.left_item_id]),
        right_item=_item_summary(items_by_id[corr.right_item_id]),
        relation_type=corr.relation_type,  # type: ignore[arg-type]
        similarity_score=round(float(corr.similarity_score), 4),
        match_reasons=dict(corr.match_reasons or {}),
        review_status=corr.review_status,  # type: ignore[arg-type]
        epistemic_label=corr.epistemic_label,
        detector_version=corr.detector_version,
        reviewed_by_user_id=str(corr.reviewed_by_user_id) if corr.reviewed_by_user_id else None,
        reviewed_at=corr.reviewed_at.isoformat() if corr.reviewed_at else None,
        created_at=corr.created_at.isoformat(),
        updated_at=corr.updated_at.isoformat(),
    )


def _run_to_response(run: CorrelationRun) -> CorrelationRunResponse:
    return CorrelationRunResponse(
        id=str(run.id),
        organization_id=str(run.organization_id) if run.organization_id else None,
        triggered_by_user_id=str(run.triggered_by_user_id) if run.triggered_by_user_id else None,
        scope=run.scope,  # type: ignore[arg-type]
        status=run.status,  # type: ignore[arg-type]
        items_compared=run.items_compared,
        links_created=run.links_created,
        links_updated=run.links_updated,
        exact_duplicates_found=run.exact_duplicates_found,
        duration_ms=run.duration_ms,
        error_message=run.error_message,
        started_at=run.started_at.isoformat(),
        finished_at=run.finished_at.isoformat() if run.finished_at else None,
    )


def _load_items_map(
    db: Session,
    rows: list[IntelligenceCorrelation],
) -> dict[UUID, IntelligenceItem]:
    ids: set[UUID] = set()
    for row in rows:
        ids.add(row.left_item_id)
        ids.add(row.right_item_id)
    if not ids:
        return {}
    found = list(
        db.execute(select(IntelligenceItem).where(IntelligenceItem.id.in_(ids))).scalars().all()
    )
    return {item.id: item for item in found}


@router.post("/run", response_model=CorrelationRunResponse)
def trigger_correlation_run(
    payload: CorrelationRunRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CorrelationRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    if payload.scope == "all" and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to run shared global correlation scope.",
        )
    _bind_context(db, user)
    run = run_correlation_job(
        db,
        actor_user_id=user.id,
        actor_org_id=user.organization_id,
        is_admin=user.role == Role.ADMIN.value,
        scope=payload.scope,
        max_items=payload.max_items,
    )
    return _run_to_response(run)


@router.get("", response_model=CorrelationListResponse)
def list_correlations(
    relation_type: RelationType | None = Query(default=None),  # noqa: B008
    review_status: ReviewStatus | None = Query(default=None),  # noqa: B008
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),  # noqa: B008
    item_id: UUID | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CorrelationListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        IntelligenceCorrelation.organization_id.is_(None),
        IntelligenceCorrelation.organization_id == user.organization_id,
    )
    conditions = [base_scope]
    if relation_type is not None:
        conditions.append(IntelligenceCorrelation.relation_type == relation_type)
    if review_status is not None:
        conditions.append(IntelligenceCorrelation.review_status == review_status)
    if min_score > 0.0:
        conditions.append(IntelligenceCorrelation.similarity_score >= min_score)
    if item_id is not None:
        conditions.append(
            or_(
                IntelligenceCorrelation.left_item_id == item_id,
                IntelligenceCorrelation.right_item_id == item_id,
            )
        )

    total = int(
        db.execute(select(func.count(IntelligenceCorrelation.id)).where(*conditions)).scalar_one()
        or 0
    )
    rows = list(
        db.execute(
            select(IntelligenceCorrelation)
            .where(*conditions)
            .order_by(
                IntelligenceCorrelation.similarity_score.desc(),
                IntelligenceCorrelation.created_at.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    items_map = _load_items_map(db, rows)
    valid_rows = [r for r in rows if r.left_item_id in items_map and r.right_item_id in items_map]

    rel_counts = dict(
        db.execute(
            select(
                IntelligenceCorrelation.relation_type,
                func.count(IntelligenceCorrelation.id),
            )
            .where(base_scope)
            .group_by(IntelligenceCorrelation.relation_type)
        ).all()
    )
    rev_counts = dict(
        db.execute(
            select(
                IntelligenceCorrelation.review_status,
                func.count(IntelligenceCorrelation.id),
            )
            .where(base_scope)
            .group_by(IntelligenceCorrelation.review_status)
        ).all()
    )
    summary_counts = {
        "total": sum(int(v) for v in rel_counts.values()),
        "duplicates": int(rel_counts.get("exact_duplicate", 0))
        + int(rel_counts.get("near_duplicate", 0)),
        "shared_ioc_cve": int(rel_counts.get("shared_ioc", 0))
        + int(rel_counts.get("shared_cve", 0)),
        "shared_mitre": int(rel_counts.get("shared_mitre", 0)),
        "confirmed": int(rev_counts.get("confirmed", 0)),
        "dismissed": int(rev_counts.get("dismissed", 0)),
    }

    return CorrelationListResponse(
        items=[_to_response(r, items_map) for r in valid_rows],
        total=total,
        limit=limit,
        offset=offset,
        summary_counts=summary_counts,
    )


@router.get("/items/{item_id}", response_model=list[CorrelationResponse])
def list_item_correlations(
    item_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[CorrelationResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        IntelligenceCorrelation.organization_id.is_(None),
        IntelligenceCorrelation.organization_id == user.organization_id,
    )
    rows = list(
        db.execute(
            select(IntelligenceCorrelation)
            .where(
                base_scope,
                or_(
                    IntelligenceCorrelation.left_item_id == item_id,
                    IntelligenceCorrelation.right_item_id == item_id,
                ),
            )
            .order_by(IntelligenceCorrelation.similarity_score.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    items_map = _load_items_map(db, rows)
    return [
        _to_response(r, items_map)
        for r in rows
        if r.left_item_id in items_map and r.right_item_id in items_map
    ]


@router.patch("/{correlation_id}/review", response_model=CorrelationResponse)
def review_correlation(
    correlation_id: UUID,
    payload: CorrelationReviewRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CorrelationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    corr = db.execute(
        select(IntelligenceCorrelation).where(
            IntelligenceCorrelation.id == correlation_id,
            or_(
                IntelligenceCorrelation.organization_id.is_(None),
                IntelligenceCorrelation.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if corr is None:
        raise HTTPException(status_code=404, detail="Correlation link not found.")
    if corr.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to review shared global correlation links.",
        )

    corr.review_status = payload.review_status
    if payload.review_status == "confirmed":
        corr.epistemic_label = "analyst_assessment"
    corr.reviewed_by_user_id = user.id
    corr.reviewed_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="correlation.reviewed",
        target_type="intelligence_correlation",
        target_id=str(corr.id),
        details={
            "review_status": corr.review_status,
            "epistemic_label": corr.epistemic_label,
            "relation_type": corr.relation_type,
        },
    )
    db.commit()
    db.refresh(corr)
    items_map = _load_items_map(db, [corr])
    return _to_response(corr, items_map)


@router.get("/runs", response_model=CorrelationRunListResponse)
def list_correlation_runs(
    limit: int = Query(default=25, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CorrelationRunListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        CorrelationRun.organization_id.is_(None),
        CorrelationRun.organization_id == user.organization_id,
    )
    total = int(
        db.execute(select(func.count(CorrelationRun.id)).where(base_scope)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(CorrelationRun)
            .where(base_scope)
            .order_by(CorrelationRun.started_at.desc(), CorrelationRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return CorrelationRunListResponse(
        items=[_run_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
