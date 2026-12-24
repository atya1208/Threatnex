from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import ShiftHandover, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.handovers.schemas import (
    CreateHandoverRequest,
    HandoverPeriod,
    HandoverResponse,
    HandoverStatus,
    UpdateHandoverRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/handovers", tags=["Shift Handover & Sitrep Log"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(item: ShiftHandover) -> HandoverResponse:
    return HandoverResponse(
        id=str(item.id),
        organization_id=str(item.organization_id),
        handover_code=item.handover_code,
        report_period=item.report_period,  # type: ignore[arg-type]
        shift_label=item.shift_label,
        summary=item.summary,
        top_themes=list(item.top_themes or []),
        top_cves=list(item.top_cves or []),
        top_malware=list(item.top_malware or []),
        top_actors=list(item.top_actors or []),
        open_actions=list(item.open_actions or []),
        recommended_focus=list(item.recommended_focus or []),
        metrics_snapshot=dict(item.metrics_snapshot or {}),
        status=item.status,  # type: ignore[arg-type]
        created_by_user_id=str(item.created_by_user_id) if item.created_by_user_id else None,
        signed_off_by_user_id=(
            str(item.signed_off_by_user_id) if item.signed_off_by_user_id else None
        ),
        signed_off_at=item.signed_off_at,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@router.get("", response_model=list[HandoverResponse])
def list_handovers(
    report_period: HandoverPeriod | None = None,
    status: HandoverStatus | None = None,
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[HandoverResponse]:
    """List org-scoped shift handovers and daily/weekly executive sitreps."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    filters = [ShiftHandover.organization_id == user.organization_id]
    if report_period:
        filters.append(ShiftHandover.report_period == report_period)
    if status:
        filters.append(ShiftHandover.status == status)

    rows = (
        db.execute(
            select(ShiftHandover)
            .where(*filters)
            .order_by(ShiftHandover.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_to_response(r) for r in rows]


@router.post("", response_model=HandoverResponse, status_code=201)
def create_handover(
    payload: CreateHandoverRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HandoverResponse:
    """Create a draft shift handover or executive sitrep entry."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    count = (
        db.execute(
            select(func.count(ShiftHandover.id)).where(
                ShiftHandover.organization_id == user.organization_id
            )
        ).scalar_one()
        or 0
    )
    item = ShiftHandover(
        organization_id=user.organization_id,
        handover_code=f"SITREP-{count + 1:03d}",
        report_period=payload.report_period,
        shift_label=payload.shift_label.strip(),
        summary=payload.summary.strip(),
        top_themes=payload.top_themes,
        top_cves=payload.top_cves,
        top_malware=payload.top_malware,
        top_actors=payload.top_actors,
        open_actions=payload.open_actions,
        recommended_focus=payload.recommended_focus,
        metrics_snapshot=payload.metrics_snapshot,
        status="draft",
        created_by_user_id=user.id,
    )
    db.add(item)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="handover.created",
        target_type="shift_handover",
        target_id=str(item.id),
        details={"code": item.handover_code, "period": item.report_period},
    )
    db.commit()
    db.refresh(item)
    return _to_response(item)


@router.patch("/{handover_id}", response_model=HandoverResponse)
def update_handover(
    handover_id: UUID,
    payload: UpdateHandoverRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HandoverResponse:
    """Update a draft handover; signed-off handovers are immutable (409)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    item = db.execute(
        select(ShiftHandover).where(
            ShiftHandover.id == handover_id,
            ShiftHandover.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Shift handover not found.")
    if item.status == "signed_off":
        raise HTTPException(
            status_code=409,
            detail="Signed-off sitrep is immutable and cannot be modified.",
        )

    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(item, k, v.strip() if isinstance(v, str) else v)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="handover.updated",
        target_type="shift_handover",
        target_id=str(item.id),
        details={"code": item.handover_code, "fields": sorted(updates.keys())},
    )
    db.commit()
    db.refresh(item)
    return _to_response(item)


@router.post("/{handover_id}/sign-off", response_model=HandoverResponse)
def sign_off_handover(
    handover_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HandoverResponse:
    """Immutably sign off a shift handover / sitrep."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    item = db.execute(
        select(ShiftHandover).where(
            ShiftHandover.id == handover_id,
            ShiftHandover.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Shift handover not found.")
    if item.status == "signed_off":
        raise HTTPException(status_code=409, detail="Shift handover is already signed off.")

    item.status = "signed_off"
    item.signed_off_by_user_id = user.id
    item.signed_off_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="handover.signed_off",
        target_type="shift_handover",
        target_id=str(item.id),
        details={"code": item.handover_code},
    )
    db.commit()
    db.refresh(item)
    return _to_response(item)
