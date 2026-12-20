from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import ContentProcessingRun, IntelligenceItem, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.processing.normalizer import process_content
from app.modules.processing.schemas import (
    ExtractedIOCs,
    ProcessingItemListResponse,
    ProcessingItemResponse,
    ProcessingPreviewRequest,
    ProcessingPreviewResponse,
    ProcessingRunListResponse,
    ProcessingRunRequest,
    ProcessingRunResponse,
    ProcessingStatus,
)
from app.modules.processing.service import apply_processing_to_item, run_batch_processing
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, Role, require_permission

router = APIRouter(prefix="/processing", tags=["Content Processing Engine"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _item_to_response(item: IntelligenceItem) -> ProcessingItemResponse:
    raw_iocs = item.extracted_iocs or {}
    return ProcessingItemResponse(
        id=str(item.id),
        organization_id=str(item.organization_id) if item.organization_id else None,
        scope="shared" if item.organization_id is None else "org",
        source_name_snapshot=item.source_name_snapshot,
        canonical_url=item.canonical_url,
        original_title=item.title,
        published_at=item.published_at.isoformat() if item.published_at else None,
        collected_at=item.collected_at.isoformat(),
        content_hash=item.content_hash,
        epistemic_label=item.epistemic_label,
        normalized_title=item.normalized_title,
        cleaned_text=item.cleaned_text,
        normalized_fingerprint=item.normalized_fingerprint,
        extracted_iocs=ExtractedIOCs(
            ipv4=list(raw_iocs.get("ipv4", [])),
            domains=list(raw_iocs.get("domains", [])),
            urls=list(raw_iocs.get("urls", [])),
            hashes=list(raw_iocs.get("hashes", [])),
            emails=list(raw_iocs.get("emails", [])),
        ),
        cve_ids=list(item.cve_ids or []),
        mitre_techniques=list(item.mitre_techniques or []),
        word_count=item.word_count,
        processing_status=item.processing_status,  # type: ignore[arg-type]
        processor_version=item.processor_version,
        processed_at=item.processed_at.isoformat() if item.processed_at else None,
    )


def _run_to_response(run: ContentProcessingRun) -> ProcessingRunResponse:
    return ProcessingRunResponse(
        id=str(run.id),
        organization_id=str(run.organization_id) if run.organization_id else None,
        triggered_by_user_id=str(run.triggered_by_user_id) if run.triggered_by_user_id else None,
        mode=run.mode,  # type: ignore[arg-type]
        status=run.status,  # type: ignore[arg-type]
        items_scanned=run.items_scanned,
        items_processed=run.items_processed,
        items_failed=run.items_failed,
        duration_ms=run.duration_ms,
        error_message=run.error_message,
        started_at=run.started_at.isoformat(),
        finished_at=run.finished_at.isoformat() if run.finished_at else None,
    )


@router.post("/preview", response_model=ProcessingPreviewResponse)
def preview_processing(
    payload: ProcessingPreviewRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
) -> ProcessingPreviewResponse:
    """Stateless dry-run normalization & IOC/CVE/ATT&CK extraction (zero DB writes)."""
    res = process_content(payload.title, payload.text)
    return ProcessingPreviewResponse(
        processor_version=res.processor_version,
        normalized_title=res.normalized_title,
        cleaned_text=res.cleaned_text,
        word_count=res.word_count,
        normalized_fingerprint=res.normalized_fingerprint,
        extracted_iocs=ExtractedIOCs(**res.extracted_iocs),
        cve_ids=res.cve_ids,
        mitre_techniques=res.mitre_techniques,
    )


@router.post("/run", response_model=ProcessingRunResponse)
def trigger_processing_run(
    payload: ProcessingRunRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProcessingRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run = run_batch_processing(
        db,
        actor_user_id=user.id,
        actor_org_id=user.organization_id,
        is_admin=user.role == Role.ADMIN.value,
        reprocess_all=payload.reprocess_all,
    )
    return _run_to_response(run)


@router.post("/items/{item_id}", response_model=ProcessingItemResponse)
def reprocess_single_item(
    item_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProcessingItemResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    item = db.execute(
        select(IntelligenceItem).where(
            IntelligenceItem.id == item_id,
            or_(
                IntelligenceItem.organization_id.is_(None),
                IntelligenceItem.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Intelligence item not found.")
    if item.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to reprocess shared intelligence items.",
        )

    apply_processing_to_item(item)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="processing.item_processed",
        target_type="intelligence_item",
        target_id=str(item.id),
        details={
            "processor_version": item.processor_version,
            "word_count": item.word_count,
            "cve_count": len(item.cve_ids or []),
            "mitre_count": len(item.mitre_techniques or []),
        },
    )
    db.commit()
    db.refresh(item)
    return _item_to_response(item)


@router.get("/items", response_model=ProcessingItemListResponse)
def list_processing_items(
    processing_status: ProcessingStatus | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProcessingItemListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        IntelligenceItem.organization_id.is_(None),
        IntelligenceItem.organization_id == user.organization_id,
    )
    conditions = [base_scope]
    if processing_status is not None:
        conditions.append(IntelligenceItem.processing_status == processing_status)

    total = int(
        db.execute(select(func.count(IntelligenceItem.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(IntelligenceItem)
            .where(*conditions)
            .order_by(IntelligenceItem.collected_at.desc(), IntelligenceItem.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )

    count_rows = db.execute(
        select(IntelligenceItem.processing_status, func.count(IntelligenceItem.id))
        .where(base_scope)
        .group_by(IntelligenceItem.processing_status)
    ).all()
    status_counts = {"processed": 0, "pending": 0, "failed": 0}
    for st, cnt in count_rows:
        status_counts[str(st)] = int(cnt)

    return ProcessingItemListResponse(
        items=[_item_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        status_counts=status_counts,
    )


@router.get("/runs", response_model=ProcessingRunListResponse)
def list_processing_runs(
    limit: int = Query(default=25, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProcessingRunListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        ContentProcessingRun.organization_id.is_(None),
        ContentProcessingRun.organization_id == user.organization_id,
    )
    total = int(
        db.execute(select(func.count(ContentProcessingRun.id)).where(base_scope)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(ContentProcessingRun)
            .where(base_scope)
            .order_by(ContentProcessingRun.started_at.desc(), ContentProcessingRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return ProcessingRunListResponse(
        items=[_run_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
