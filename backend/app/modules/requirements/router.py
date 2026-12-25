from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import HuntCase, IntelRequirement, ThreatReport, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.requirements.schemas import (
    CreateRequirementRequest,
    GeoTier,
    RequirementListResponse,
    RequirementPriority,
    RequirementResponse,
    RequirementStatus,
    RequirementSummaryResponse,
    RequirementType,
    UpdateRequirementRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record, has_module_action
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/requirements", tags=["Intelligence Requirements (PIR/RFI)"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(req: IntelRequirement) -> RequirementResponse:
    return RequirementResponse(
        id=str(req.id),
        organization_id=str(req.organization_id),
        requirement_code=req.requirement_code,
        requirement_type=req.requirement_type,  # type: ignore[arg-type]
        title=req.title,
        question=req.question,
        priority=req.priority,  # type: ignore[arg-type]
        status=req.status,  # type: ignore[arg-type]
        requester_name=req.requester_name,
        sector_focus=req.sector_focus,
        answer_summary=req.answer_summary,
        geo_tier=getattr(req, "geo_tier", "P3_GLOBAL"),  # type: ignore[arg-type]
        linked_hunt_case_id=(
            str(req.linked_hunt_case_id) if getattr(req, "linked_hunt_case_id", None) else None
        ),
        linked_report_id=(
            str(req.linked_report_id) if getattr(req, "linked_report_id", None) else None
        ),
        due_at=req.due_at,
        answered_at=req.answered_at,
        created_by_user_id=str(req.created_by_user_id) if req.created_by_user_id else None,
        created_at=req.created_at,
        updated_at=req.updated_at,
    )


def _next_requirement_code(db: Session, org_id: UUID, req_type: RequirementType) -> str:
    prefix = "PIR" if req_type == "pir" else "RFI"
    existing_count = (
        db.execute(
            select(func.count(IntelRequirement.id)).where(
                IntelRequirement.organization_id == org_id,
                IntelRequirement.requirement_type == req_type,
            )
        ).scalar_one()
        or 0
    )
    return f"{prefix}-{existing_count + 1:03d}"


@router.get("/summary", response_model=RequirementSummaryResponse)
def get_requirements_summary(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RequirementSummaryResponse:
    """Return KPI counts for PIR/RFI tracker header strip."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "view"):
        raise HTTPException(status_code=403, detail="Missing collection:view permission.")
    _bind_context(db, user)

    rows = (
        db.execute(
            select(IntelRequirement).where(IntelRequirement.organization_id == user.organization_id)
        )
        .scalars()
        .all()
    )
    return RequirementSummaryResponse(
        total=len(rows),
        open=sum(1 for r in rows if r.status == "open"),
        in_progress=sum(1 for r in rows if r.status == "in_progress"),
        answered=sum(1 for r in rows if r.status == "answered"),
        closed=sum(1 for r in rows if r.status == "closed"),
        pir_count=sum(1 for r in rows if r.requirement_type == "pir"),
        rfi_count=sum(1 for r in rows if r.requirement_type == "rfi"),
        critical_open=sum(
            1 for r in rows if r.priority == "critical" and r.status in ("open", "in_progress")
        ),
        p1_india_count=sum(1 for r in rows if getattr(r, "geo_tier", "P3_GLOBAL") == "P1_INDIA"),
        p2_neighbours_count=sum(
            1 for r in rows if getattr(r, "geo_tier", "P3_GLOBAL") == "P2_NEIGHBOURS"
        ),
        p3_global_count=sum(1 for r in rows if getattr(r, "geo_tier", "P3_GLOBAL") == "P3_GLOBAL"),
    )


def _validate_requirement_links(
    db: Session,
    *,
    user: User,
    hunt_case_id: UUID | None,
    report_id: UUID | None,
) -> None:
    assert user.organization_id is not None
    if hunt_case_id is not None:
        case = db.execute(
            select(HuntCase)
            .where(HuntCase.id == hunt_case_id)
            .where(HuntCase.organization_id == user.organization_id)
        ).scalar_one_or_none()
        if case is None or not can_access_record(
            db,
            user,
            organization_id=user.organization_id,
            entity_type="hunt_case",
            entity_id=case.id,
            owner_user_id=getattr(case, "owner_user_id", None),
            visibility=getattr(case, "visibility", "org_wide") or "org_wide",
        ):
            raise HTTPException(status_code=404, detail="Linked hunt case not found.")
    if report_id is not None:
        rpt = db.execute(
            select(ThreatReport)
            .where(ThreatReport.id == report_id)
            .where(ThreatReport.organization_id == user.organization_id)
        ).scalar_one_or_none()
        if rpt is None or not can_access_record(
            db,
            user,
            organization_id=user.organization_id,
            entity_type="threat_report",
            entity_id=rpt.id,
            owner_user_id=getattr(rpt, "author_user_id", None),
            visibility=getattr(rpt, "visibility", "org_wide") or "org_wide",
        ):
            raise HTTPException(status_code=404, detail="Linked report not found.")


@router.get("", response_model=RequirementListResponse)
def list_requirements(
    requirement_type: RequirementType | None = None,
    status: RequirementStatus | None = None,
    priority: RequirementPriority | None = None,
    geo_tier: GeoTier | None = None,
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RequirementListResponse:
    """List org-scoped PIR and RFI records."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "view"):
        raise HTTPException(status_code=403, detail="Missing collection:view permission.")
    _bind_context(db, user)

    filters = [IntelRequirement.organization_id == user.organization_id]
    if requirement_type:
        filters.append(IntelRequirement.requirement_type == requirement_type)
    if status:
        filters.append(IntelRequirement.status == status)
    if priority:
        filters.append(IntelRequirement.priority == priority)
    if geo_tier:
        filters.append(IntelRequirement.geo_tier == geo_tier)

    total = db.execute(select(func.count(IntelRequirement.id)).where(*filters)).scalar_one() or 0
    rows = (
        db.execute(
            select(IntelRequirement)
            .where(*filters)
            .order_by(IntelRequirement.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return RequirementListResponse(
        items=[_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("", response_model=RequirementResponse, status_code=201)
def create_requirement(
    payload: CreateRequirementRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RequirementResponse:
    """Create a new org-scoped PIR or RFI."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "create"):
        raise HTTPException(status_code=403, detail="Missing collection:create permission.")
    _bind_context(db, user)

    _validate_requirement_links(
        db,
        user=user,
        hunt_case_id=payload.linked_hunt_case_id,
        report_id=payload.linked_report_id,
    )
    code = _next_requirement_code(db, user.organization_id, payload.requirement_type)
    req = IntelRequirement(
        organization_id=user.organization_id,
        requirement_code=code,
        requirement_type=payload.requirement_type,
        title=payload.title,
        question=payload.question,
        priority=payload.priority,
        status="open",
        requester_name=payload.requester_name,
        sector_focus=payload.sector_focus,
        geo_tier=payload.geo_tier,
        linked_hunt_case_id=payload.linked_hunt_case_id,
        linked_report_id=payload.linked_report_id,
        due_at=payload.due_at,
        created_by_user_id=user.id,
    )
    db.add(req)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="requirement.created",
        target_type="intel_requirement",
        target_id=str(req.id),
        details={"code": req.requirement_code, "type": req.requirement_type},
    )
    db.commit()
    db.refresh(req)
    return _to_response(req)


@router.patch("/{requirement_id}", response_model=RequirementResponse)
def update_requirement(
    requirement_id: UUID,
    payload: UpdateRequirementRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> RequirementResponse:
    """Update status, priority, or inline answer for a PIR/RFI."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "edit"):
        raise HTTPException(status_code=403, detail="Missing collection:edit permission.")
    _bind_context(db, user)

    req = db.execute(
        select(IntelRequirement).where(
            IntelRequirement.id == requirement_id,
            IntelRequirement.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if req is None:
        raise HTTPException(status_code=404, detail="Intelligence requirement not found.")

    updates = payload.model_dump(exclude_unset=True)
    if "linked_hunt_case_id" in updates or "linked_report_id" in updates:
        _validate_requirement_links(
            db,
            user=user,
            hunt_case_id=updates.get("linked_hunt_case_id"),
            report_id=updates.get("linked_report_id"),
        )
    for field, value in updates.items():
        setattr(req, field, value)

    if updates.get("status") == "answered" and req.answered_at is None:
        req.answered_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="requirement.updated",
        target_type="intel_requirement",
        target_id=str(req.id),
        details={"code": req.requirement_code, "fields": sorted(updates.keys())},
    )
    db.commit()
    db.refresh(req)
    return _to_response(req)


@router.delete("/{requirement_id}", status_code=204)
def delete_requirement(
    requirement_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    """Delete an org-scoped PIR/RFI."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "delete"):
        raise HTTPException(status_code=403, detail="Missing collection:delete permission.")
    _bind_context(db, user)

    req = db.execute(
        select(IntelRequirement).where(
            IntelRequirement.id == requirement_id,
            IntelRequirement.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if req is None:
        raise HTTPException(status_code=404, detail="Intelligence requirement not found.")

    code = req.requirement_code
    db.delete(req)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="requirement.deleted",
        target_type="intel_requirement",
        target_id=str(requirement_id),
        details={"code": code},
    )
    db.commit()
    return Response(status_code=204)
