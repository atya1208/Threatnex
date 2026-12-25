from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    HuntCase,
    IntelRequirement,
    ShiftHandover,
    User,
    UserSession,
    WatchlistHit,
)
from app.db.rls import set_tenant_context
from app.modules.assets.router import SLA_TARGET_HOURS
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.handovers.schemas import (
    CarryoverHandoverRequest,
    CreateHandoverRequest,
    HandoverPeriod,
    HandoverResponse,
    HandoverStatus,
    UpdateHandoverRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record, has_module_action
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
        carried_over_from_id=(
            str(item.carried_over_from_id)
            if getattr(item, "carried_over_from_id", None)
            else None
        ),
        geo_tier_summary=dict(getattr(item, "geo_tier_summary", None) or {}),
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
    if not has_module_action(db, user, "reporting", "view"):
        raise HTTPException(status_code=403, detail="Missing reporting:view permission.")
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


def _build_geo_tier_summary(db: Session, user: User) -> dict[str, int]:
    """Deterministically summarize open operational counts without leaking private records."""
    assert user.organization_id is not None
    org_id = user.organization_id
    now = datetime.now(UTC)

    hits = list(
        db.execute(select(WatchlistHit).where(WatchlistHit.organization_id == org_id))
        .scalars()
        .all()
    )
    reqs = list(
        db.execute(select(IntelRequirement).where(IntelRequirement.organization_id == org_id))
        .scalars()
        .all()
    )
    cases = list(
        db.execute(select(HuntCase).where(HuntCase.organization_id == org_id)).scalars().all()
    )
    visible_open_cases = [
        c
        for c in cases
        if c.status in ("open", "active", "monitoring")
        and can_access_record(
            db,
            user,
            organization_id=org_id,
            entity_type="hunt_case",
            entity_id=c.id,
            owner_user_id=getattr(c, "owner_user_id", None),
            visibility=getattr(c, "visibility", "org_wide") or "org_wide",
        )
    ]
    open_reqs = [r for r in reqs if r.status in ("open", "in_progress")]

    stale_hits = 0
    for h in hits:
        created = h.created_at if h.created_at.tzinfo else h.created_at.replace(tzinfo=UTC)
        age_h = max(0.0, (now - created).total_seconds() / 3600.0)
        if h.triage_status in ("new", "triaging") and age_h > SLA_TARGET_HOURS.get(h.geo_tier, 24):
            stale_hits += 1

    return {
        "P1_INDIA": sum(1 for h in hits if h.geo_tier == "P1_INDIA")
        + sum(1 for r in open_reqs if getattr(r, "geo_tier", "P3_GLOBAL") == "P1_INDIA"),
        "P2_NEIGHBOURS": sum(1 for h in hits if h.geo_tier == "P2_NEIGHBOURS")
        + sum(1 for r in open_reqs if getattr(r, "geo_tier", "P3_GLOBAL") == "P2_NEIGHBOURS"),
        "P3_GLOBAL": sum(1 for h in hits if h.geo_tier == "P3_GLOBAL")
        + sum(1 for r in open_reqs if getattr(r, "geo_tier", "P3_GLOBAL") == "P3_GLOBAL"),
        "stale_hit_count": stale_hits,
        "escalated_hit_count": sum(1 for h in hits if h.triage_status == "escalated"),
        "open_requirements_count": len(open_reqs),
        "open_hunt_cases_count": len(visible_open_cases),
    }


def _execute_carryover(
    db: Session,
    *,
    user: User,
    source_id: UUID | None,
    payload: CarryoverHandoverRequest,
) -> HandoverResponse:
    assert user.organization_id is not None
    org_id = user.organization_id
    if source_id is not None:
        source = db.execute(
            select(ShiftHandover).where(
                ShiftHandover.id == source_id,
                ShiftHandover.organization_id == org_id,
            )
        ).scalar_one_or_none()
    else:
        source = (
            db.execute(
                select(ShiftHandover)
                .where(
                    ShiftHandover.organization_id == org_id,
                    ShiftHandover.status == "signed_off",
                )
                .order_by(ShiftHandover.signed_off_at.desc(), ShiftHandover.created_at.desc())
            )
            .scalars()
            .first()
        )
    if source is None:
        raise HTTPException(status_code=404, detail="Source shift handover not found.")

    if not payload.force_new:
        existing_dup = db.execute(
            select(ShiftHandover).where(
                ShiftHandover.organization_id == org_id,
                ShiftHandover.carried_over_from_id == source.id,
                ShiftHandover.status == "draft",
            )
        ).scalar_one_or_none()
        if existing_dup is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Draft carryover {existing_dup.handover_code} already exists from "
                    f"{source.handover_code}. Pass force_new=true to create another."
                ),
            )

    geo_summary = _build_geo_tier_summary(db, user)
    count = (
        db.execute(
            select(func.count(ShiftHandover.id)).where(ShiftHandover.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    new_item = ShiftHandover(
        organization_id=org_id,
        handover_code=f"SITREP-{count + 1:03d}",
        report_period=payload.report_period,
        shift_label=(payload.shift_label or f"Carryover from {source.handover_code}")[:120],
        summary=(
            f"Carried over from {source.handover_code} ({source.shift_label}).\n{source.summary}"
        ),
        top_themes=list(source.top_themes or []),
        top_cves=list(source.top_cves or []),
        top_malware=list(source.top_malware or []),
        top_actors=list(source.top_actors or []),
        open_actions=list(source.open_actions or []),
        recommended_focus=list(source.recommended_focus or []),
        metrics_snapshot=dict(geo_summary),
        carried_over_from_id=source.id,
        geo_tier_summary=geo_summary,
        status="draft",
        created_by_user_id=user.id,
    )
    db.add(new_item)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="handover.carried_over",
        target_type="shift_handover",
        target_id=str(new_item.id),
        details={
            "code": new_item.handover_code,
            "carried_over_from_id": str(source.id),
            "geo_tier_summary": geo_summary,
        },
    )
    db.commit()
    db.refresh(new_item)
    return _to_response(new_item)


@router.post("/carryover", response_model=HandoverResponse, status_code=201)
def carryover_latest_handover(
    payload: CarryoverHandoverRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HandoverResponse:
    """Create a draft handover carried over from the latest signed-off shift."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "reporting", "create"):
        raise HTTPException(status_code=403, detail="Missing reporting:create permission.")
    _bind_context(db, user)
    return _execute_carryover(db, user=user, source_id=None, payload=payload)


@router.post("/{source_id}/carryover", response_model=HandoverResponse, status_code=201)
def carryover_specific_handover(
    source_id: UUID,
    payload: CarryoverHandoverRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HandoverResponse:
    """Create a draft handover carried over from an explicit prior shift handover."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "reporting", "create"):
        raise HTTPException(status_code=403, detail="Missing reporting:create permission.")
    _bind_context(db, user)
    return _execute_carryover(db, user=user, source_id=source_id, payload=payload)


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
    if not has_module_action(db, user, "reporting", "create"):
        raise HTTPException(status_code=403, detail="Missing reporting:create permission.")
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
        geo_tier_summary=_build_geo_tier_summary(db, user),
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
    if not has_module_action(db, user, "reporting", "edit"):
        raise HTTPException(status_code=403, detail="Missing reporting:edit permission.")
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
    if not has_module_action(db, user, "reporting", "edit"):
        raise HTTPException(status_code=403, detail="Missing reporting:edit permission.")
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
    item.geo_tier_summary = _build_geo_tier_summary(db, user)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="handover.signed_off",
        target_type="shift_handover",
        target_id=str(item.id),
        details={"code": item.handover_code, "geo_tier_summary": item.geo_tier_summary},
    )
    db.commit()
    db.refresh(item)
    return _to_response(item)
