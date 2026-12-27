from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import FeedFetchRun, IntelligenceItem, IntelligenceSource, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.feeds.schemas import (
    BatchFetchResponse,
    FeedFetchRunListResponse,
    FeedFetchRunResponse,
    FeedRetentionResponse,
    FetchRunStatus,
    IntelligenceItemListResponse,
    IntelligenceItemResponse,
)
from app.modules.feeds.service import ingest_source
from app.modules.users.rbac import Permission, Role, require_permission
from app.services.feed_retention import prune_feed_data

router = APIRouter(prefix="/feeds", tags=["Feed Ingestion"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _item_to_response(item: IntelligenceItem) -> IntelligenceItemResponse:
    return IntelligenceItemResponse(
        id=str(item.id),
        organization_id=str(item.organization_id) if item.organization_id else None,
        source_id=str(item.source_id),
        source_name_snapshot=item.source_name_snapshot,
        external_id=item.external_id,
        canonical_url=item.canonical_url,
        title=item.title,
        summary=item.summary,
        raw_categories=list(item.raw_categories or []),
        published_at=item.published_at.isoformat() if item.published_at else None,
        collected_at=item.collected_at.isoformat(),
        content_hash=item.content_hash,
        epistemic_label=item.epistemic_label,
    )


def _run_to_response(run: FeedFetchRun) -> FeedFetchRunResponse:
    return FeedFetchRunResponse(
        id=str(run.id),
        organization_id=str(run.organization_id) if run.organization_id else None,
        source_id=str(run.source_id),
        triggered_by_user_id=str(run.triggered_by_user_id) if run.triggered_by_user_id else None,
        status=run.status,  # type: ignore[arg-type]
        http_status=run.http_status,
        items_fetched=run.items_fetched,
        items_created=run.items_created,
        items_skipped=run.items_skipped,
        duration_ms=run.duration_ms,
        error_message=run.error_message,
        started_at=run.started_at.isoformat(),
        finished_at=run.finished_at.isoformat() if run.finished_at else None,
    )


@router.get("/items", response_model=IntelligenceItemListResponse)
def list_intel_items(
    source_id: UUID | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=100, ge=1, le=500),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IntelligenceItemListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    conditions = [
        or_(
            IntelligenceItem.organization_id.is_(None),
            IntelligenceItem.organization_id == user.organization_id,
        )
    ]
    if source_id is not None:
        conditions.append(IntelligenceItem.source_id == source_id)

    total = int(
        db.execute(select(func.count(IntelligenceItem.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(IntelligenceItem)
            .where(*conditions)
            .order_by(
                func.least(
                    func.coalesce(
                        IntelligenceItem.published_at,
                        IntelligenceItem.collected_at,
                        IntelligenceItem.created_at,
                    ),
                    func.coalesce(
                        IntelligenceItem.collected_at,
                        IntelligenceItem.created_at,
                        func.now(),
                    ),
                )
                .desc()
                .nulls_last(),
                IntelligenceItem.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return IntelligenceItemListResponse(
        items=[_item_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/runs", response_model=FeedFetchRunListResponse)
def list_fetch_runs(
    source_id: UUID | None = Query(default=None),  # noqa: B008
    status: FetchRunStatus | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=100, ge=1, le=500),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> FeedFetchRunListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    conditions = [
        or_(
            FeedFetchRun.organization_id.is_(None),
            FeedFetchRun.organization_id == user.organization_id,
        )
    ]
    if source_id is not None:
        conditions.append(FeedFetchRun.source_id == source_id)
    if status is not None:
        conditions.append(FeedFetchRun.status == status)

    total = int(
        db.execute(select(func.count(FeedFetchRun.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(FeedFetchRun)
            .where(*conditions)
            .order_by(FeedFetchRun.started_at.desc(), FeedFetchRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return FeedFetchRunListResponse(
        items=[_run_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/sources/{source_id}/fetch", response_model=FeedFetchRunResponse)
def trigger_single_source_fetch(
    source_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> FeedFetchRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    source = db.execute(
        select(IntelligenceSource).where(
            IntelligenceSource.id == source_id,
            or_(
                IntelligenceSource.organization_id.is_(None),
                IntelligenceSource.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if source is None:
        raise HTTPException(status_code=404, detail="Source not found.")
    if source.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to trigger fetches for shared sources.",
        )

    run = ingest_source(
        db,
        source,
        actor_user_id=user.id,
        actor_org_id=user.organization_id,
    )
    return _run_to_response(run)


@router.post("/fetch-enabled", response_model=BatchFetchResponse)
def trigger_fetch_enabled(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BatchFetchResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    scope_filter = (
        or_(
            IntelligenceSource.organization_id.is_(None),
            IntelligenceSource.organization_id == user.organization_id,
        )
        if user.role == Role.ADMIN.value
        else IntelligenceSource.organization_id == user.organization_id
    )

    sources = list(
        db.execute(
            select(IntelligenceSource)
            .where(
                scope_filter,
                IntelligenceSource.is_enabled.is_(True),
                IntelligenceSource.source_type != "manual",
            )
            .order_by(
                IntelligenceSource.last_fetched_at.asc().nulls_first(),
                IntelligenceSource.name.asc(),
            )
            .limit(100)
        )
        .scalars()
        .all()
    )

    runs: list[FeedFetchRunResponse] = []
    for src in sources:
        # Re-bind tenant context per transaction after ingest_source commits
        _bind_context(db, user)
        run = ingest_source(
            db,
            src,
            actor_user_id=user.id,
            actor_org_id=user.organization_id,
        )
        runs.append(_run_to_response(run))

    return BatchFetchResponse(runs=runs, total_sources_attempted=len(runs))


@router.post("/retention/prune", response_model=FeedRetentionResponse)
def prune_expired_feed_data(
    dry_run: bool = Query(default=False),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> FeedRetentionResponse:
    """Admin-only retention prune for expired unreferenced items, stale IOCs, and fetch runs."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    result = prune_feed_data(db, organization_id=user.organization_id, dry_run=dry_run)
    return FeedRetentionResponse(**result)
