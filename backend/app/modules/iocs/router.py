from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.iocs.schemas import (
    IOCClassification,
    IOCCreateRequest,
    IOCFacets,
    IOCListResponse,
    IOCResponse,
    IOCSeverity,
    IOCSortOrder,
    IOCStatus,
    IOCType,
    IOCUpdateRequest,
)
from app.modules.iocs.service import (
    compute_ioc_facets,
    create_or_merge_ioc,
    render_iocs_csv,
    render_iocs_json,
    render_iocs_txt,
    update_ioc,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/iocs", tags=["IOC Manager"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(row: IOC) -> IOCResponse:
    return IOCResponse(
        id=str(row.id),
        organization_id=str(row.organization_id),
        created_by_user_id=str(row.created_by_user_id) if row.created_by_user_id else None,
        ioc_type=row.ioc_type,  # type: ignore[arg-type]
        raw_value=row.raw_value,
        normalized_value=row.normalized_value,
        defanged_value=row.defanged_value,
        source_name=row.source_name,
        source_reference_url=row.source_reference_url,
        intelligence_item_id=str(row.intelligence_item_id) if row.intelligence_item_id else None,
        certin_advisory_id=str(row.certin_advisory_id) if row.certin_advisory_id else None,
        status=row.status,  # type: ignore[arg-type]
        severity=row.severity,  # type: ignore[arg-type]
        confidence=int(row.confidence),
        classification=row.classification,  # type: ignore[arg-type]
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        tags=list(row.tags or []),
        description=row.description,
        first_seen_at=row.first_seen_at.isoformat() if row.first_seen_at else None,
        last_seen_at=row.last_seen_at.isoformat() if row.last_seen_at else None,
        sighting_count=int(row.sighting_count),
        ioc_subtype=row.ioc_subtype,
        network_scope=row.network_scope or "unknown",
        is_routable=row.is_routable,
        validation_status=row.validation_status or "valid",
        validation_warnings=list(row.validation_warnings or []),
        classified_at=row.classified_at.isoformat() if row.classified_at else None,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


def _filter_rows(
    all_rows: list[IOC],
    *,
    ioc_type: IOCType | None,
    ioc_status: IOCStatus | None,
    severity: IOCSeverity | None,
    classification: IOCClassification | None,
    tag: str | None,
    search: str | None,
    min_confidence: int,
    sort: IOCSortOrder,
) -> list[IOC]:
    norm_tag = tag.strip().lower() if tag else None
    norm_search = search.strip().lower() if search else None

    out: list[IOC] = []
    for row in all_rows:
        if ioc_type is not None and row.ioc_type != ioc_type:
            continue
        if ioc_status is not None and row.status != ioc_status:
            continue
        if severity is not None and row.severity != severity:
            continue
        if classification is not None and row.classification != classification:
            continue
        if int(row.confidence) < min_confidence:
            continue
        if norm_tag and norm_tag not in {str(t).lower() for t in (row.tags or [])}:
            continue
        if norm_search:
            hay = (
                f"{row.normalized_value} {row.defanged_value} "
                f"{row.source_name} {row.description or ''}"
            ).lower()
            if norm_search not in hay:
                continue
        out.append(row)

    if sort == "oldest":
        out.sort(key=lambda r: r.created_at)
    elif sort == "confidence_desc":
        out.sort(key=lambda r: (-int(r.confidence), r.created_at))
    elif sort == "sightings_desc":
        out.sort(key=lambda r: (-int(r.sighting_count), r.created_at))
    else:
        out.sort(key=lambda r: r.created_at, reverse=True)
    return out


@router.get("/export")
def export_iocs(
    export_format: Literal["csv", "json", "txt"] = Query(default="csv", alias="format"),  # noqa: B008
    defang: bool = Query(default=True),  # noqa: B008
    ioc_type: IOCType | None = Query(default=None),  # noqa: B008
    ioc_status: IOCStatus | None = Query(default=None, alias="status"),  # noqa: B008
    severity: IOCSeverity | None = Query(default=None),  # noqa: B008
    classification: IOCClassification | None = Query(default=None),  # noqa: B008
    tag: str | None = Query(default=None, max_length=40),  # noqa: B008
    search: str | None = Query(default=None, max_length=200),  # noqa: B008
    min_confidence: int = Query(default=0, ge=0, le=100),  # noqa: B008
    sort: IOCSortOrder = Query(default="newest"),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    all_rows = list(
        db.execute(
            select(IOC)
            .where(IOC.organization_id == user.organization_id)
            .order_by(IOC.created_at.desc())
        )
        .scalars()
        .all()
    )
    filtered = _filter_rows(
        all_rows,
        ioc_type=ioc_type,
        ioc_status=ioc_status,
        severity=severity,
        classification=classification,
        tag=tag,
        search=search,
        min_confidence=min_confidence,
        sort=sort,
    )
    suffix = "defanged" if defang else "refanged"
    if export_format == "json":
        return Response(
            content=render_iocs_json(filtered, defang=defang),
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="threatnex-iocs-{suffix}.json"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    if export_format == "txt":
        return Response(
            content=render_iocs_txt(filtered, defang=defang),
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="threatnex-iocs-{suffix}.txt"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    csv_body = render_iocs_csv(filtered, defang=defang)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="threatnex-iocs-{suffix}.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("", response_model=IOCListResponse)
def list_iocs(
    ioc_type: IOCType | None = Query(default=None),  # noqa: B008
    ioc_status: IOCStatus | None = Query(default=None, alias="status"),  # noqa: B008
    severity: IOCSeverity | None = Query(default=None),  # noqa: B008
    classification: IOCClassification | None = Query(default=None),  # noqa: B008
    tag: str | None = Query(default=None, max_length=40),  # noqa: B008
    search: str | None = Query(default=None, max_length=200),  # noqa: B008
    min_confidence: int = Query(default=0, ge=0, le=100),  # noqa: B008
    sort: IOCSortOrder = Query(default="newest"),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    all_rows = list(
        db.execute(
            select(IOC)
            .where(IOC.organization_id == user.organization_id)
            .order_by(IOC.created_at.desc())
        )
        .scalars()
        .all()
    )
    facets = compute_ioc_facets(all_rows)
    filtered = _filter_rows(
        all_rows,
        ioc_type=ioc_type,
        ioc_status=ioc_status,
        severity=severity,
        classification=classification,
        tag=tag,
        search=search,
        min_confidence=min_confidence,
        sort=sort,
    )
    total = len(filtered)
    page = filtered[offset : offset + limit]
    return IOCListResponse(
        items=[_to_response(r) for r in page],
        total=total,
        limit=limit,
        offset=offset,
        facets=IOCFacets(**facets),
    )


@router.get("/{ioc_id}", response_model=IOCResponse)
def get_ioc(
    ioc_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IOC).where(IOC.id == ioc_id, IOC.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="IOC not found.")
    return _to_response(row)


@router.post("", response_model=IOCResponse)
def create_org_ioc(
    payload: IOCCreateRequest,
    response: Response,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc, created_new = create_or_merge_ioc(
        db,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    response.status_code = status.HTTP_201_CREATED if created_new else status.HTTP_200_OK
    return _to_response(ioc)


@router.patch("/{ioc_id}", response_model=IOCResponse)
def update_org_ioc(
    ioc_id: UUID,
    payload: IOCUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IOC).where(IOC.id == ioc_id, IOC.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="IOC not found.")
    updated = update_ioc(
        db,
        ioc=row,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return _to_response(updated)


@router.delete("/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_org_ioc(
    ioc_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IOC).where(IOC.id == ioc_id, IOC.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="IOC not found.")

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="ioc.deleted",
        target_type="ioc",
        target_id=str(row.id),
        details={"ioc_type": row.ioc_type},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
