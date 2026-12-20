from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IntelligenceBookmark, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.bookmarks.schemas import (
    ArchiveState,
    BookmarkClassification,
    BookmarkCreateRequest,
    BookmarkFacets,
    BookmarkListResponse,
    BookmarkPriority,
    BookmarkRecordType,
    BookmarkResponse,
    BookmarkUpdateRequest,
)
from app.modules.bookmarks.service import compute_facets, create_bookmark, update_bookmark
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/bookmarks", tags=["Intelligence Bookmark & Archive"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(row: IntelligenceBookmark) -> BookmarkResponse:
    source_present = (
        row.intel_item_id is not None
        if row.record_type == "intel_item"
        else row.certin_advisory_id is not None
    )
    return BookmarkResponse(
        id=str(row.id),
        organization_id=str(row.organization_id),
        created_by_user_id=str(row.created_by_user_id) if row.created_by_user_id else None,
        record_type=row.record_type,  # type: ignore[arg-type]
        intel_item_id=str(row.intel_item_id) if row.intel_item_id else None,
        certin_advisory_id=str(row.certin_advisory_id) if row.certin_advisory_id else None,
        source_record_present=source_present,
        title_snapshot=row.title_snapshot,
        source_name_snapshot=row.source_name_snapshot,
        original_url_snapshot=row.original_url_snapshot,
        published_at_snapshot=(
            row.published_at_snapshot.isoformat() if row.published_at_snapshot else None
        ),
        collected_at_snapshot=row.collected_at_snapshot.isoformat(),
        tags=list(row.tags or []),
        classification=row.classification,  # type: ignore[arg-type]
        priority=row.priority,  # type: ignore[arg-type]
        folder=row.folder,
        annotation=row.annotation,
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        is_archived=bool(row.is_archived),
        archived_at=row.archived_at.isoformat() if row.archived_at else None,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


@router.get("", response_model=BookmarkListResponse)
def list_bookmarks(
    archive_state: ArchiveState = Query(default="active"),  # noqa: B008
    record_type: BookmarkRecordType | None = Query(default=None),  # noqa: B008
    classification: BookmarkClassification | None = Query(default=None),  # noqa: B008
    priority: BookmarkPriority | None = Query(default=None),  # noqa: B008
    folder: str | None = Query(default=None, max_length=64),  # noqa: B008
    tag: str | None = Query(default=None, max_length=40),  # noqa: B008
    search: str | None = Query(default=None, max_length=200),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BookmarkListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    all_org_rows = list(
        db.execute(
            select(IntelligenceBookmark)
            .where(IntelligenceBookmark.organization_id == user.organization_id)
            .order_by(IntelligenceBookmark.created_at.desc(), IntelligenceBookmark.id.desc())
        )
        .scalars()
        .all()
    )
    facets_data = compute_facets(all_org_rows)

    norm_folder = folder.strip().lower() if folder else None
    norm_tag = tag.strip().lower() if tag else None
    norm_search = search.strip().lower() if search else None

    filtered: list[IntelligenceBookmark] = []
    for row in all_org_rows:
        if archive_state == "active" and row.is_archived:
            continue
        if archive_state == "archived" and not row.is_archived:
            continue
        if record_type is not None and row.record_type != record_type:
            continue
        if classification is not None and row.classification != classification:
            continue
        if priority is not None and row.priority != priority:
            continue
        if norm_folder and row.folder.lower() != norm_folder:
            continue
        if norm_tag and norm_tag not in {str(t).lower() for t in (row.tags or [])}:
            continue
        if norm_search:
            haystack = (
                f"{row.title_snapshot} {row.source_name_snapshot} "
                f"{row.annotation or ''} {' '.join(row.tags or [])}"
            ).lower()
            if norm_search not in haystack:
                continue
        filtered.append(row)

    total = len(filtered)
    page = filtered[offset : offset + limit]
    return BookmarkListResponse(
        items=[_to_response(r) for r in page],
        total=total,
        limit=limit,
        offset=offset,
        facets=BookmarkFacets(**facets_data),  # type: ignore[arg-type]
    )


@router.get("/{bookmark_id}", response_model=BookmarkResponse)
def get_bookmark(
    bookmark_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BookmarkResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IntelligenceBookmark).where(
            IntelligenceBookmark.id == bookmark_id,
            IntelligenceBookmark.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Bookmark not found.")
    return _to_response(row)


@router.post("", response_model=BookmarkResponse, status_code=status.HTTP_201_CREATED)
def create_org_bookmark(
    payload: BookmarkCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BookmarkResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    bookmark = create_bookmark(
        db,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return _to_response(bookmark)


@router.patch("/{bookmark_id}", response_model=BookmarkResponse)
def update_org_bookmark(
    bookmark_id: UUID,
    payload: BookmarkUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BookmarkResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IntelligenceBookmark).where(
            IntelligenceBookmark.id == bookmark_id,
            IntelligenceBookmark.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Bookmark not found.")
    updated = update_bookmark(
        db,
        bookmark=row,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return _to_response(updated)


@router.delete("/{bookmark_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_org_bookmark(
    bookmark_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IntelligenceBookmark).where(
            IntelligenceBookmark.id == bookmark_id,
            IntelligenceBookmark.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Bookmark not found.")

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="bookmark.deleted",
        target_type="intelligence_bookmark",
        target_id=str(row.id),
        details={"record_type": row.record_type, "folder": row.folder},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
