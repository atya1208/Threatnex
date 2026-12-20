from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import IOCImportBatch, IOCImportItem, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.ioc_imports.schemas import (
    BulkImportPreviewResponse,
    BulkImportRequest,
    ImportBatchDetailResponse,
    ImportBatchListResponse,
    ImportBatchSummaryResponse,
    ImportItemResponse,
    ImportItemStatus,
)
from app.modules.ioc_imports.service import (
    execute_bulk_import,
    preview_bulk_import,
    render_batch_items_csv,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/ioc-imports", tags=["Bulk IOC Import"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _batch_to_response(b: IOCImportBatch) -> ImportBatchSummaryResponse:
    return ImportBatchSummaryResponse(
        id=str(b.id),
        organization_id=str(b.organization_id),
        created_by_user_id=str(b.created_by_user_id) if b.created_by_user_id else None,
        source_name=b.source_name,
        source_reference_url=b.source_reference_url,
        input_format=b.input_format,  # type: ignore[arg-type]
        filename=b.filename,
        on_duplicate=b.on_duplicate,  # type: ignore[arg-type]
        default_severity=b.default_severity,  # type: ignore[arg-type]
        default_confidence=int(b.default_confidence),
        default_classification=b.default_classification,  # type: ignore[arg-type]
        default_epistemic_label=b.default_epistemic_label,  # type: ignore[arg-type]
        default_tags=list(b.default_tags or []),
        status=b.status,  # type: ignore[arg-type]
        total_rows=int(b.total_rows),
        created_count=int(b.created_count),
        merged_count=int(b.merged_count),
        duplicate_count=int(b.duplicate_count),
        invalid_count=int(b.invalid_count),
        failed_count=int(b.failed_count),
        pending_count=int(b.pending_count),
        duration_ms=int(b.duration_ms),
        started_at=b.started_at.isoformat(),
        finished_at=b.finished_at.isoformat() if b.finished_at else None,
        created_at=b.created_at.isoformat(),
    )


def _item_to_response(item: IOCImportItem) -> ImportItemResponse:
    return ImportItemResponse(
        id=str(item.id),
        batch_id=str(item.batch_id),
        row_number=int(item.row_number),
        raw_value=item.raw_value,
        detected_ioc_type=item.detected_ioc_type,
        normalized_value=item.normalized_value,
        defanged_value=item.defanged_value,
        item_status=item.item_status,  # type: ignore[arg-type]
        error_message=item.error_message,
        ioc_id=str(item.ioc_id) if item.ioc_id else None,
        created_at=item.created_at.isoformat(),
    )


@router.post("/preview", response_model=BulkImportPreviewResponse)
def preview_import(
    payload: BulkImportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> BulkImportPreviewResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    return preview_bulk_import(db, payload=payload, actor_org_id=user.organization_id)


@router.post(
    "/batches",
    response_model=ImportBatchDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def run_import_batch(
    payload: BulkImportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ImportBatchDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    batch, items = execute_bulk_import(
        db,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
    )
    return ImportBatchDetailResponse(
        batch=_batch_to_response(batch),
        items=[_item_to_response(i) for i in items[:100]],
        items_total=len(items),
        limit=100,
        offset=0,
    )


@router.get("/batches", response_model=ImportBatchListResponse)
def list_import_batches(
    limit: int = Query(default=25, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ImportBatchListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base = IOCImportBatch.organization_id == user.organization_id
    total = int(db.execute(select(func.count(IOCImportBatch.id)).where(base)).scalar_one() or 0)
    rows = list(
        db.execute(
            select(IOCImportBatch)
            .where(base)
            .order_by(IOCImportBatch.created_at.desc(), IOCImportBatch.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return ImportBatchListResponse(
        items=[_batch_to_response(b) for b in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/batches/{batch_id}", response_model=ImportBatchDetailResponse)
def get_import_batch_detail(
    batch_id: UUID,
    item_status: ImportItemStatus | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=100, ge=1, le=500),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ImportBatchDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    batch = db.execute(
        select(IOCImportBatch).where(
            IOCImportBatch.id == batch_id,
            IOCImportBatch.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if batch is None:
        raise HTTPException(status_code=404, detail="Import batch not found.")

    conditions = [
        IOCImportItem.batch_id == batch.id,
        IOCImportItem.organization_id == user.organization_id,
    ]
    if item_status is not None:
        conditions.append(IOCImportItem.item_status == item_status)

    items_total = int(
        db.execute(select(func.count(IOCImportItem.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(IOCImportItem)
            .where(*conditions)
            .order_by(IOCImportItem.row_number.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return ImportBatchDetailResponse(
        batch=_batch_to_response(batch),
        items=[_item_to_response(r) for r in rows],
        items_total=items_total,
        limit=limit,
        offset=offset,
    )


@router.get("/batches/{batch_id}/export")
def export_import_batch_csv(
    batch_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    batch = db.execute(
        select(IOCImportBatch).where(
            IOCImportBatch.id == batch_id,
            IOCImportBatch.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if batch is None:
        raise HTTPException(status_code=404, detail="Import batch not found.")

    rows = list(
        db.execute(
            select(IOCImportItem)
            .where(
                IOCImportItem.batch_id == batch.id,
                IOCImportItem.organization_id == user.organization_id,
            )
            .order_by(IOCImportItem.row_number.asc())
        )
        .scalars()
        .all()
    )
    csv_body = render_batch_items_csv(rows)
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="threatnex-ioc-import-{batch.id}.csv"'
        },
    )
