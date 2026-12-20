from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import EntityCorrelation, EntityCorrelationRun, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.threat_correlation.engine import DIRECT_RELATION_TYPES, build_neighborhood_graph
from app.modules.threat_correlation.schemas import (
    EntityCorrelationFacets,
    EntityCorrelationListResponse,
    EntityCorrelationResponse,
    EntityCorrelationRunResponse,
    EscalateToHuntResponse,
    ManualCorrelationRequest,
    NeighborhoodResponse,
    ReviewCorrelationRequest,
    RunCorrelationRequest,
)
from app.modules.threat_correlation.service import (
    create_manual_correlation,
    escalate_correlation_to_hunt,
    review_correlation,
    run_cross_entity_correlation,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/threat-correlation", tags=["Threat Correlation Engine"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _to_response(row: EntityCorrelation) -> EntityCorrelationResponse:
    return EntityCorrelationResponse(
        id=row.id,
        organization_id=row.organization_id,
        is_shared=row.organization_id is None,
        left_entity_type=row.left_entity_type,  # type: ignore[arg-type]
        right_entity_type=row.right_entity_type,  # type: ignore[arg-type]
        left_entity_key=row.left_entity_key,
        right_entity_key=row.right_entity_key,
        left_entity_id=row.left_entity_id,
        right_entity_id=row.right_entity_id,
        left_label_snapshot=row.left_label_snapshot,
        right_label_snapshot=row.right_label_snapshot,
        relation_type=row.relation_type,  # type: ignore[arg-type]
        correlation_score=round(float(row.correlation_score), 2),
        match_reasons=row.match_reasons or {},
        provenance_refs=row.provenance_refs or [],
        review_status=row.review_status,  # type: ignore[arg-type]
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        detector_version=row.detector_version,
        reviewed_by_user_id=row.reviewed_by_user_id,
        reviewed_at=row.reviewed_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _to_run_response(row: EntityCorrelationRun) -> EntityCorrelationRunResponse:
    return EntityCorrelationRunResponse(
        id=row.id,
        organization_id=row.organization_id,
        scope=row.scope,
        status=row.status,
        entities_scanned=row.entities_scanned,
        links_created=row.links_created,
        links_updated=row.links_updated,
        direct_links_found=row.direct_links_found,
        derived_links_found=row.derived_links_found,
        duration_ms=row.duration_ms,
        error_message=row.error_message,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


@router.post("/run", response_model=EntityCorrelationRunResponse)
def trigger_correlation_run(
    payload: RunCorrelationRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EntityCorrelationRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run = run_cross_entity_correlation(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        scope=payload.scope,
    )
    return _to_run_response(run)


@router.get("/runs", response_model=list[EntityCorrelationRunResponse])
def list_correlation_runs(
    limit: int = Query(default=20, ge=1, le=50),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[EntityCorrelationRunResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(
            select(EntityCorrelationRun)
            .where(
                or_(
                    EntityCorrelationRun.organization_id.is_(None),
                    EntityCorrelationRun.organization_id == user.organization_id,
                )
            )
            .order_by(EntityCorrelationRun.started_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_to_run_response(r) for r in rows]


@router.get("/neighborhood", response_model=NeighborhoodResponse)
def get_entity_neighborhood(
    entity_key: str = Query(min_length=3, max_length=160),
    depth: int = Query(default=1, ge=1, le=2),
    max_nodes: int = Query(default=50, ge=1, le=50),
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    include_dismissed: bool = Query(default=False),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NeighborhoodResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    all_rows = list(
        db.execute(
            select(EntityCorrelation).where(
                or_(
                    EntityCorrelation.organization_id.is_(None),
                    EntityCorrelation.organization_id == user.organization_id,
                )
            )
        )
        .scalars()
        .all()
    )
    graph = build_neighborhood_graph(
        root_entity_key=entity_key.strip(),
        rows=all_rows,
        depth=depth,
        max_nodes=max_nodes,
        min_score=min_score,
        include_dismissed=include_dismissed,
    )
    return NeighborhoodResponse(**graph)


@router.get("", response_model=EntityCorrelationListResponse)
def list_entity_correlations(
    entity_type: str | None = Query(default=None, max_length=32),
    entity_key: str | None = Query(default=None, max_length=160),
    relation_type: str | None = Query(default=None, max_length=32),
    review_status: str | None = Query(default=None, max_length=24),
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EntityCorrelationListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    visibility = or_(
        EntityCorrelation.organization_id.is_(None),
        EntityCorrelation.organization_id == user.organization_id,
    )
    all_visible = list(db.execute(select(EntityCorrelation).where(visibility)).scalars().all())
    rel_counts = Counter(r.relation_type for r in all_visible)
    rev_counts = Counter(r.review_status for r in all_visible)
    total_direct = sum(1 for r in all_visible if r.relation_type in DIRECT_RELATION_TYPES)
    total_derived = len(all_visible) - total_direct

    q = select(EntityCorrelation).where(visibility)
    if entity_type and entity_type.strip():
        et = entity_type.strip()
        q = q.where(
            or_(
                EntityCorrelation.left_entity_type == et,
                EntityCorrelation.right_entity_type == et,
            )
        )
    if entity_key and entity_key.strip():
        ek = entity_key.strip()
        q = q.where(
            or_(
                EntityCorrelation.left_entity_key == ek,
                EntityCorrelation.right_entity_key == ek,
            )
        )
    if relation_type and relation_type.strip():
        q = q.where(EntityCorrelation.relation_type == relation_type.strip())
    if review_status and review_status.strip():
        q = q.where(EntityCorrelation.review_status == review_status.strip())
    if min_score > 0.0:
        q = q.where(EntityCorrelation.correlation_score >= min_score)
    if search and search.strip():
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                EntityCorrelation.left_label_snapshot.ilike(like),
                EntityCorrelation.right_label_snapshot.ilike(like),
                EntityCorrelation.left_entity_key.ilike(like),
                EntityCorrelation.right_entity_key.ilike(like),
            )
        )

    total = int(db.execute(select(func.count()).select_from(q.subquery())).scalar_one() or 0)
    rows = list(
        db.execute(
            q.order_by(
                EntityCorrelation.correlation_score.desc(),
                EntityCorrelation.updated_at.desc(),
            )
            .offset(offset)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return EntityCorrelationListResponse(
        items=[_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        facets=EntityCorrelationFacets(
            by_relation_type=dict(rel_counts),
            by_review_status=dict(rev_counts),
            total_direct=total_direct,
            total_derived=total_derived,
        ),
    )


@router.post(
    "/manual",
    response_model=EntityCorrelationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_manual_link(
    payload: ManualCorrelationRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EntityCorrelationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_manual_correlation(
        db,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )
    return _to_response(row)


@router.patch("/{correlation_id}/review", response_model=EntityCorrelationResponse)
def patch_review_correlation(
    correlation_id: UUID,
    payload: ReviewCorrelationRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EntityCorrelationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = review_correlation(
        db,
        correlation_id=correlation_id,
        review_status=payload.review_status,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )
    return _to_response(row)


@router.post("/{correlation_id}/escalate-to-hunt", response_model=EscalateToHuntResponse)
def post_escalate_to_hunt(
    correlation_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EscalateToHuntResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    case_id, case_code = escalate_correlation_to_hunt(
        db,
        correlation_id=correlation_id,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return EscalateToHuntResponse(
        hunt_case_id=case_id,
        case_code=case_code,
        correlation_id=correlation_id,
    )
