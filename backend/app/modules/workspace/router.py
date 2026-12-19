from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import AnalystNote, AnalystTask, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission
from app.modules.workspace.schemas import (
    CreateNoteRequest,
    CreateTaskRequest,
    EpistemicLabel,
    NoteListResponse,
    NoteResponse,
    TaskListResponse,
    TaskPriority,
    TaskResponse,
    TaskStatus,
    UpdateTaskRequest,
)

router = APIRouter(prefix="/workspace", tags=["Analyst Workspace"])


def _task_to_response(task: AnalystTask) -> TaskResponse:
    return TaskResponse(
        id=str(task.id),
        organization_id=str(task.organization_id),
        owner_user_id=str(task.owner_user_id),
        title=task.title,
        description=task.description,
        status=task.status,  # type: ignore[arg-type]
        priority=task.priority,  # type: ignore[arg-type]
        due_at=task.due_at.isoformat() if task.due_at else None,
        created_at=task.created_at.isoformat(),
        updated_at=task.updated_at.isoformat(),
    )


def _note_to_response(note: AnalystNote) -> NoteResponse:
    return NoteResponse(
        id=str(note.id),
        organization_id=str(note.organization_id),
        author_user_id=str(note.author_user_id),
        task_id=str(note.task_id) if note.task_id else None,
        title=note.title,
        content=note.content,
        epistemic_label=note.epistemic_label,  # type: ignore[arg-type]
        created_at=note.created_at.isoformat(),
        updated_at=note.updated_at.isoformat(),
    )


@router.get("/tasks", response_model=TaskListResponse)
def list_tasks(
    status: TaskStatus | None = Query(default=None),  # noqa: B008
    priority: TaskPriority | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TaskListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    conditions = [AnalystTask.organization_id == org_id]
    if status is not None:
        conditions.append(AnalystTask.status == status)
    if priority is not None:
        conditions.append(AnalystTask.priority == priority)

    total = int(db.execute(select(func.count(AnalystTask.id)).where(*conditions)).scalar_one() or 0)
    rows = list(
        db.execute(
            select(AnalystTask)
            .where(*conditions)
            .order_by(AnalystTask.created_at.desc(), AnalystTask.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return TaskListResponse(
        items=[_task_to_response(t) for t in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/tasks", response_model=TaskResponse, status_code=201)
def create_task(
    payload: CreateTaskRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TaskResponse:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    task = AnalystTask(
        organization_id=org_id,
        owner_user_id=user.id,
        title=payload.title,
        description=payload.description,
        status=payload.status,
        priority=payload.priority,
        due_at=payload.due_at,
    )
    db.add(task)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="workspace.task_created",
        target_type="analyst_task",
        target_id=str(task.id),
        details={"title": task.title, "status": task.status, "priority": task.priority},
    )
    db.commit()
    db.refresh(task)
    return _task_to_response(task)


@router.patch("/tasks/{task_id}", response_model=TaskResponse)
def update_task(
    task_id: UUID,
    payload: UpdateTaskRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TaskResponse:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    task = db.execute(
        select(AnalystTask).where(
            AnalystTask.id == task_id,
            AnalystTask.organization_id == org_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found.")

    changed: dict[str, object] = {}
    for field in ("title", "description", "status", "priority", "due_at"):
        val = getattr(payload, field)
        if field in payload.model_fields_set and getattr(task, field) != val:
            setattr(task, field, val)
            changed[field] = val.isoformat() if hasattr(val, "isoformat") else val

    db.flush()
    if changed:
        record_audit_event(
            db,
            organization_id=org_id,
            actor_user_id=user.id,
            action="workspace.task_updated",
            target_type="analyst_task",
            target_id=str(task.id),
            details=changed,
        )
    db.commit()
    db.refresh(task)
    return _task_to_response(task)


@router.delete("/tasks/{task_id}", status_code=204)
def delete_task(
    task_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    task = db.execute(
        select(AnalystTask).where(
            AnalystTask.id == task_id,
            AnalystTask.organization_id == org_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found.")

    title = task.title
    db.delete(task)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="workspace.task_deleted",
        target_type="analyst_task",
        target_id=str(task_id),
        details={"title": title},
    )
    db.commit()
    return Response(status_code=204)


@router.get("/notes", response_model=NoteListResponse)
def list_notes(
    task_id: UUID | None = Query(default=None),  # noqa: B008
    epistemic_label: EpistemicLabel | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NoteListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    conditions = [AnalystNote.organization_id == org_id]
    if task_id is not None:
        conditions.append(AnalystNote.task_id == task_id)
    if epistemic_label is not None:
        conditions.append(AnalystNote.epistemic_label == epistemic_label)

    total = int(db.execute(select(func.count(AnalystNote.id)).where(*conditions)).scalar_one() or 0)
    rows = list(
        db.execute(
            select(AnalystNote)
            .where(*conditions)
            .order_by(AnalystNote.created_at.desc(), AnalystNote.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return NoteListResponse(
        items=[_note_to_response(n) for n in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/notes", response_model=NoteResponse, status_code=201)
def create_note(
    payload: CreateNoteRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NoteResponse:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    if payload.task_id is not None:
        linked = db.execute(
            select(AnalystTask.id).where(
                AnalystTask.id == payload.task_id,
                AnalystTask.organization_id == org_id,
            )
        ).scalar_one_or_none()
        if linked is None:
            raise HTTPException(status_code=404, detail="Linked task not found in organization.")

    note = AnalystNote(
        organization_id=org_id,
        author_user_id=user.id,
        task_id=payload.task_id,
        title=payload.title,
        content=payload.content,
        epistemic_label=payload.epistemic_label,
    )
    db.add(note)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="workspace.note_created",
        target_type="analyst_note",
        target_id=str(note.id),
        details={
            "title": note.title,
            "epistemic_label": note.epistemic_label,
            "task_id": str(note.task_id) if note.task_id else None,
        },
    )
    db.commit()
    db.refresh(note)
    return _note_to_response(note)


@router.delete("/notes/{note_id}", status_code=204)
def delete_note(
    note_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id)

    note = db.execute(
        select(AnalystNote).where(
            AnalystNote.id == note_id,
            AnalystNote.organization_id == org_id,
        )
    ).scalar_one_or_none()
    if note is None:
        raise HTTPException(status_code=404, detail="Note not found.")

    title = note.title
    label = note.epistemic_label
    db.delete(note)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=user.id,
        action="workspace.note_deleted",
        target_type="analyst_note",
        target_id=str(note_id),
        details={"title": title, "epistemic_label": label},
    )
    db.commit()
    return Response(status_code=204)
