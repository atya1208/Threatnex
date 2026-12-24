from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import InvestigationPlaybook, PlaybookRun, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.playbooks.presets import PLAYBOOK_PRESETS
from app.modules.playbooks.schemas import (
    CreatePlaybookRequest,
    PlaybookCategory,
    PlaybookResponse,
    PlaybookRunResponse,
    PlaybookStep,
    SeedPlaybooksResponse,
    StartPlaybookRunRequest,
    UpdatePlaybookRunRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/playbooks", tags=["Investigation Playbooks"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_playbook_response(pb: InvestigationPlaybook) -> PlaybookResponse:
    return PlaybookResponse(
        id=str(pb.id),
        organization_id=str(pb.organization_id),
        playbook_code=pb.playbook_code,
        title=pb.title,
        artifact_type=pb.artifact_type,
        category=pb.category,  # type: ignore[arg-type]
        goal=pb.goal,
        steps=[PlaybookStep(**s) for s in (pb.steps or [])],
        is_preset=pb.is_preset,
        created_by_user_id=str(pb.created_by_user_id) if pb.created_by_user_id else None,
        created_at=pb.created_at,
        updated_at=pb.updated_at,
    )


def _to_run_response(run: PlaybookRun) -> PlaybookRunResponse:
    return PlaybookRunResponse(
        id=str(run.id),
        organization_id=str(run.organization_id),
        playbook_id=str(run.playbook_id),
        target_value=run.target_value,
        status=run.status,  # type: ignore[arg-type]
        completed_steps=list(run.completed_steps or []),
        notes=run.notes,
        started_by_user_id=str(run.started_by_user_id) if run.started_by_user_id else None,
        completed_at=run.completed_at,
        created_at=run.created_at,
        updated_at=run.updated_at,
    )


@router.get("/presets")
def list_playbook_presets(
    artifact_type: str | None = None,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, object]:
    """Return built-in WF-001..WF-010 and PB-001..PB-003 zero-budget presets."""
    _sess, _user = auth
    norm = artifact_type.strip().lower() if artifact_type else None
    items = [p for p in PLAYBOOK_PRESETS if not norm or p["artifact_type"] == norm]
    return {"total": len(items), "items": items}


@router.post("/presets/seed", response_model=SeedPlaybooksResponse)
def seed_playbook_presets(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SeedPlaybooksResponse:
    """Idempotently seed all 13 built-in playbooks into the current organization."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    created = 0
    skipped = 0
    for preset in PLAYBOOK_PRESETS:
        existing = db.execute(
            select(InvestigationPlaybook.id).where(
                InvestigationPlaybook.organization_id == user.organization_id,
                InvestigationPlaybook.playbook_code == preset["playbook_code"],
            )
        ).scalar_one_or_none()
        if existing is not None:
            skipped += 1
            continue

        pb = InvestigationPlaybook(
            organization_id=user.organization_id,
            playbook_code=preset["playbook_code"],
            title=preset["title"],
            artifact_type=preset["artifact_type"],
            category=preset["category"],
            goal=preset["goal"],
            steps=preset["steps"],
            is_preset=True,
            created_by_user_id=user.id,
        )
        db.add(pb)
        db.flush()
        created += 1

    if created:
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="playbooks.presets_seeded",
            target_type="investigation_playbook",
            target_id=str(user.organization_id),
            details={"created": created, "skipped": skipped},
        )
    db.commit()
    return SeedPlaybooksResponse(
        created=created,
        skipped_existing=skipped,
        total_presets=len(PLAYBOOK_PRESETS),
    )


@router.get("/runs", response_model=list[PlaybookRunResponse])
def list_playbook_runs(
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[PlaybookRunResponse]:
    """List recent playbook execution runs for the current organization."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = (
        db.execute(
            select(PlaybookRun)
            .where(PlaybookRun.organization_id == user.organization_id)
            .order_by(PlaybookRun.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_to_run_response(r) for r in rows]


@router.patch("/runs/{run_id}", response_model=PlaybookRunResponse)
def update_playbook_run(
    run_id: UUID,
    payload: UpdatePlaybookRunRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PlaybookRunResponse:
    """Update step completion or close a playbook run."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    run = db.execute(
        select(PlaybookRun).where(
            PlaybookRun.id == run_id,
            PlaybookRun.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="Playbook run not found.")

    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(run, k, v)
    if updates.get("status") == "completed" and run.completed_at is None:
        run.completed_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="playbook_run.updated",
        target_type="playbook_run",
        target_id=str(run.id),
        details={"status": run.status},
    )
    db.commit()
    db.refresh(run)
    return _to_run_response(run)


@router.get("", response_model=list[PlaybookResponse])
def list_playbooks(
    artifact_type: str | None = None,
    category: PlaybookCategory | None = None,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[PlaybookResponse]:
    """List org-scoped investigation playbooks."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    filters = [InvestigationPlaybook.organization_id == user.organization_id]
    if artifact_type:
        filters.append(InvestigationPlaybook.artifact_type == artifact_type.strip().lower())
    if category:
        filters.append(InvestigationPlaybook.category == category)

    rows = (
        db.execute(
            select(InvestigationPlaybook)
            .where(*filters)
            .order_by(InvestigationPlaybook.playbook_code.asc())
        )
        .scalars()
        .all()
    )
    return [_to_playbook_response(p) for p in rows]


@router.post("", response_model=PlaybookResponse, status_code=201)
def create_playbook(
    payload: CreatePlaybookRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PlaybookResponse:
    """Create a custom org-scoped investigation playbook."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    count = (
        db.execute(
            select(func.count(InvestigationPlaybook.id)).where(
                InvestigationPlaybook.organization_id == user.organization_id,
                InvestigationPlaybook.is_preset.is_(False),
            )
        ).scalar_one()
        or 0
    )
    code = f"CUST-{count + 1:03d}"
    pb = InvestigationPlaybook(
        organization_id=user.organization_id,
        playbook_code=code,
        title=payload.title,
        artifact_type=payload.artifact_type,
        category=payload.category,
        goal=payload.goal,
        steps=[s.model_dump() for s in payload.steps],
        is_preset=False,
        created_by_user_id=user.id,
    )
    db.add(pb)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="playbook.created",
        target_type="investigation_playbook",
        target_id=str(pb.id),
        details={"code": pb.playbook_code},
    )
    db.commit()
    db.refresh(pb)
    return _to_playbook_response(pb)


@router.post("/{playbook_id}/runs", response_model=PlaybookRunResponse, status_code=201)
def start_playbook_run(
    playbook_id: UUID,
    payload: StartPlaybookRunRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PlaybookRunResponse:
    """Start executing an org playbook against a specific artifact/target."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    pb = db.execute(
        select(InvestigationPlaybook).where(
            InvestigationPlaybook.id == playbook_id,
            InvestigationPlaybook.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if pb is None:
        raise HTTPException(status_code=404, detail="Investigation playbook not found.")

    run = PlaybookRun(
        organization_id=user.organization_id,
        playbook_id=pb.id,
        target_value=payload.target_value.strip(),
        status="in_progress",
        completed_steps=[],
        notes=payload.notes,
        started_by_user_id=user.id,
    )
    db.add(run)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="playbook_run.started",
        target_type="playbook_run",
        target_id=str(run.id),
        details={"playbook_code": pb.playbook_code, "target_value": run.target_value},
    )
    db.commit()
    db.refresh(run)
    return _to_run_response(run)
