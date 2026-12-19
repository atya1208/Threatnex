from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import SavedSearch, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.search.schemas import (
    CreateSavedSearchRequest,
    SavedSearchListResponse,
    SavedSearchResponse,
    SearchRecordType,
    SearchSeverity,
    SearchSort,
    UnifiedSearchResponse,
)
from app.modules.search.service import run_unified_search
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/search", tags=["Intelligence Search"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _saved_to_response(saved: SavedSearch) -> SavedSearchResponse:
    return SavedSearchResponse(
        id=str(saved.id),
        organization_id=str(saved.organization_id),
        owner_user_id=str(saved.owner_user_id),
        name=saved.name,
        query_text=saved.query_text,
        filters=dict(saved.filters or {}),
        created_at=saved.created_at.isoformat(),
        updated_at=saved.updated_at.isoformat(),
    )


@router.get("", response_model=UnifiedSearchResponse)
def search_intelligence(
    q: str | None = Query(default=None, max_length=256),  # noqa: B008
    record_type: SearchRecordType = Query(default="all"),  # noqa: B008
    source_id: UUID | None = Query(default=None),  # noqa: B008
    region: str | None = Query(default=None, max_length=64),  # noqa: B008
    category: str | None = Query(default=None, max_length=32),  # noqa: B008
    threat_type: str | None = Query(default=None, max_length=32),  # noqa: B008
    severity: SearchSeverity | None = Query(default=None),  # noqa: B008
    date_from: datetime | None = Query(default=None),  # noqa: B008
    date_to: datetime | None = Query(default=None),  # noqa: B008
    sort: SearchSort = Query(default="relevance"),  # noqa: B008
    limit: int = Query(default=25, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> UnifiedSearchResponse:
    if date_from is not None and date_to is not None and date_from > date_to:
        raise HTTPException(status_code=400, detail="date_from must not be later than date_to.")

    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    return run_unified_search(
        db,
        organization_id=user.organization_id,
        q=q,
        record_type=record_type,
        source_id=source_id,
        region=region,
        category=category,
        threat_type=threat_type,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/saved", response_model=SavedSearchListResponse)
def list_saved_searches(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SavedSearchListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    total = int(
        db.execute(
            select(func.count(SavedSearch.id)).where(
                SavedSearch.organization_id == user.organization_id
            )
        ).scalar_one()
        or 0
    )
    rows = list(
        db.execute(
            select(SavedSearch)
            .where(SavedSearch.organization_id == user.organization_id)
            .order_by(SavedSearch.created_at.desc(), SavedSearch.id.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    return SavedSearchListResponse(
        items=[_saved_to_response(s) for s in rows],
        total=total,
    )


@router.post("/saved", response_model=SavedSearchResponse, status_code=201)
def create_saved_search(
    payload: CreateSavedSearchRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SavedSearchResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    saved = SavedSearch(
        organization_id=user.organization_id,
        owner_user_id=user.id,
        name=payload.name,
        query_text=payload.query_text,
        filters=payload.filters,
    )
    db.add(saved)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="search.saved_created",
        target_type="saved_search",
        target_id=str(saved.id),
        details={"name": saved.name},
    )
    db.commit()
    db.refresh(saved)
    return _saved_to_response(saved)


@router.delete("/saved/{saved_id}", status_code=204)
def delete_saved_search(
    saved_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    saved = db.execute(
        select(SavedSearch).where(
            SavedSearch.id == saved_id,
            SavedSearch.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if saved is None:
        raise HTTPException(status_code=404, detail="Saved search not found.")

    name = saved.name
    db.delete(saved)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="search.saved_deleted",
        target_type="saved_search",
        target_id=str(saved_id),
        details={"name": name},
    )
    db.commit()
    return Response(status_code=204)
