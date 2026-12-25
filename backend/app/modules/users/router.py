from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx
from app.db.models import (
    CustomRole,
    HuntCase,
    RecordShare,
    RolePermission,
    Team,
    TeamMember,
    ThreatReport,
    User,
    UserPermissionOverride,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.auth.repository import revoke_all_user_sessions
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import (
    ensure_starter_roles,
    resolve_effective_permissions,
)
from app.modules.users.rbac import Permission, require_permission
from app.modules.users.schemas import (
    AddTeamMemberRequest,
    AssignCustomRoleRequest,
    ChangeRoleRequest,
    ChangeStatusRequest,
    CreateCustomRoleRequest,
    CreateTeamRequest,
    CustomRoleResponse,
    EffectivePermissionsResponse,
    InviteUserRequest,
    OrgUserResponse,
    PermissionOverrideRequest,
    PermissionOverrideResponse,
    RecordVisibilityRequest,
    RolePermissionCell,
    TeamMemberResponse,
    TeamResponse,
    UpdateRolePermissionsRequest,
)
from app.modules.users.service import (
    UserMgmtError,
    change_user_role,
    change_user_status,
    invite_org_user,
    list_org_users,
    transfer_super_admin,
)

router = APIRouter(prefix="/users", tags=["Users & RBAC"])


def _to_response(user: User) -> OrgUserResponse:
    return OrgUserResponse(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,  # type: ignore[arg-type]
        organization_id=user.organization_id,
        is_active=user.is_active,
        is_super_admin=bool(getattr(user, "is_super_admin", False)),
        custom_role_id=getattr(user, "custom_role_id", None),
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _err_resp(request: Request, err: UserMgmtError) -> JSONResponse:
    rid = getattr(request.state, "request_id", None) or request_id_ctx.get()
    return JSONResponse(
        status_code=err.status_code,
        content=build_error_payload(code=err.code, message=err.message, request_id=rid),
        headers={"X-Request-ID": rid},
    )


@router.get("", response_model=list[OrgUserResponse])
def get_members(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.USERS_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[OrgUserResponse]:
    _sess, actor = auth
    assert actor.organization_id is not None
    users = list_org_users(db, actor.organization_id, actor_user_id=actor.id)
    return [_to_response(u) for u in users]


@router.post("", response_model=OrgUserResponse, status_code=201)
def invite_member(
    payload: InviteUserRequest,
    request: Request,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> OrgUserResponse | JSONResponse:
    _sess, actor = auth
    try:
        user = invite_org_user(
            db,
            actor=actor,
            display_name=payload.display_name,
            email=payload.email,
            role=payload.role,
            initial_password=payload.initial_password,
        )
    except UserMgmtError as err:
        return _err_resp(request, err)
    return _to_response(user)


@router.patch("/{user_id}/role", response_model=dict)
def update_member_role(
    user_id: UUID,
    payload: ChangeRoleRequest,
    request: Request,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object] | JSONResponse:
    _sess, actor = auth
    try:
        user, revoked = change_user_role(
            db,
            actor=actor,
            target_user_id=user_id,
            new_role=payload.role,
        )
    except UserMgmtError as err:
        return _err_resp(request, err)
    return {
        "user": _to_response(user).model_dump(mode="json"),
        "sessions_revoked": revoked,
    }




@router.patch("/{user_id}/status", response_model=dict)
def update_member_status(
    user_id: UUID,
    payload: ChangeStatusRequest,
    request: Request,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object] | JSONResponse:
    _sess, actor = auth
    try:
        user, revoked = change_user_status(
            db,
            actor=actor,
            target_user_id=user_id,
            is_active=payload.is_active,
        )
    except UserMgmtError as err:
        return _err_resp(request, err)
    return {
        "user": _to_response(user).model_dump(mode="json"),
        "sessions_revoked": revoked,
    }


def _require_super_admin(actor: User) -> None:
    if not getattr(actor, "is_super_admin", False):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "SUPER_ADMIN_REQUIRED",
                "message": "Only the designated Super Admin can perform this action.",
            },
        )


@router.get("/roles", response_model=list[CustomRoleResponse])
def list_roles(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.USERS_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[CustomRoleResponse]:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    roles = ensure_starter_roles(db, actor.organization_id)
    perms = list(
        db.execute(
            select(RolePermission).where(RolePermission.organization_id == actor.organization_id)
        )
        .scalars()
        .all()
    )
    by_role: dict[UUID, list[RolePermissionCell]] = {}
    for p in perms:
        by_role.setdefault(p.custom_role_id, []).append(
            RolePermissionCell(
                module_key=p.module_key,  # type: ignore[arg-type]
                action_key=p.action_key,  # type: ignore[arg-type]
                allowed=p.allowed,
            )
        )
    db.commit()
    return [
        CustomRoleResponse(
            id=r.id,
            role_key=r.role_key,
            display_name=r.display_name,
            rank=r.rank,
            is_system_starter=r.is_system_starter,
            is_active=r.is_active,
            permissions=by_role.get(r.id, []),
        )
        for r in roles
    ]


@router.post("/roles", response_model=CustomRoleResponse, status_code=201)
def create_custom_role(
    payload: CreateCustomRoleRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CustomRoleResponse:
    _sess, actor = auth
    _require_super_admin(actor)
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    role_key = payload.role_key.strip().lower()
    existing = db.execute(
        select(CustomRole)
        .where(CustomRole.organization_id == actor.organization_id)
        .where(CustomRole.role_key == role_key)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Role key already exists in this organization.")
    role = CustomRole(
        id=uuid4(),
        organization_id=actor.organization_id,
        role_key=role_key,
        display_name=payload.display_name.strip(),
        rank=payload.rank,
        is_system_starter=False,
        is_active=True,
    )
    db.add(role)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="role.created",
        target_type="custom_role",
        target_id=str(role.id),
        details={"role_key": role.role_key, "rank": role.rank},
    )
    db.commit()
    return CustomRoleResponse(
        id=role.id,
        role_key=role.role_key,
        display_name=role.display_name,
        rank=role.rank,
        is_system_starter=role.is_system_starter,
        is_active=role.is_active,
        permissions=[],
    )


@router.patch("/roles/{role_id}/permissions", response_model=CustomRoleResponse)
def update_role_permissions(
    role_id: UUID,
    payload: UpdateRolePermissionsRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CustomRoleResponse:
    _sess, actor = auth
    _require_super_admin(actor)
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    role = db.execute(
        select(CustomRole)
        .where(CustomRole.id == role_id)
        .where(CustomRole.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if role is None:
        raise HTTPException(status_code=404, detail="Custom role not found.")
    existing = list(
        db.execute(
            select(RolePermission)
            .where(RolePermission.organization_id == actor.organization_id)
            .where(RolePermission.custom_role_id == role_id)
        )
        .scalars()
        .all()
    )
    by_key = {(p.module_key, p.action_key): p for p in existing}
    changed = 0
    for cell in payload.permissions:
        row = by_key.get((cell.module_key, cell.action_key))
        if row is None:
            row = RolePermission(
                id=uuid4(),
                organization_id=actor.organization_id,
                custom_role_id=role_id,
                module_key=cell.module_key,
                action_key=cell.action_key,
                allowed=cell.allowed,
            )
            db.add(row)
            existing.append(row)
            by_key[(cell.module_key, cell.action_key)] = row
            changed += 1
        elif row.allowed != cell.allowed:
            row.allowed = cell.allowed
            changed += 1
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="role.permissions_updated",
        target_type="custom_role",
        target_id=str(role_id),
        details={"role_key": role.role_key, "cells_changed": changed},
    )
    db.commit()
    return CustomRoleResponse(
        id=role.id,
        role_key=role.role_key,
        display_name=role.display_name,
        rank=role.rank,
        is_system_starter=role.is_system_starter,
        is_active=role.is_active,
        permissions=[
            RolePermissionCell(
                module_key=p.module_key,  # type: ignore[arg-type]
                action_key=p.action_key,  # type: ignore[arg-type]
                allowed=p.allowed,
            )
            for p in existing
        ],
    )


@router.patch("/{user_id}/custom-role", response_model=OrgUserResponse)
def assign_custom_role(
    user_id: UUID,
    payload: AssignCustomRoleRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> OrgUserResponse:
    _sess, actor = auth
    assert actor.organization_id is not None
    if actor.id == user_id and not getattr(actor, "is_super_admin", False):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "SELF_ESCALATION_BLOCKED",
                "message": "Users cannot modify their own assigned role.",
            },
        )
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    target = db.execute(
        select(User).where(User.id == user_id).where(User.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="Organization member not found.")
    if getattr(target, "is_super_admin", False) and not getattr(actor, "is_super_admin", False):
        raise HTTPException(status_code=403, detail={"code": "SUPER_ADMIN_REQUIRED"})
    old_id = str(target.custom_role_id) if target.custom_role_id else None
    target.custom_role_id = payload.custom_role_id
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="user.custom_role_assigned",
        target_type="user",
        target_id=str(user_id),
        details={
            "old_custom_role_id": old_id,
            "new_custom_role_id": str(payload.custom_role_id) if payload.custom_role_id else None,
        },
    )
    db.commit()
    return _to_response(target)


@router.get("/{user_id}/permissions", response_model=EffectivePermissionsResponse)
def get_user_effective_permissions(
    user_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.USERS_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EffectivePermissionsResponse:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    target = db.execute(
        select(User).where(User.id == user_id).where(User.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="Organization member not found.")
    eff = resolve_effective_permissions(db, target)
    ovrs = list(
        db.execute(
            select(UserPermissionOverride)
            .where(UserPermissionOverride.organization_id == actor.organization_id)
            .where(UserPermissionOverride.user_id == user_id)
        )
        .scalars()
        .all()
    )
    return EffectivePermissionsResponse(
        user_id=target.id,
        is_super_admin=bool(getattr(target, "is_super_admin", False)),
        custom_role_id=getattr(target, "custom_role_id", None),
        effective={mod: sorted(acts) for mod, acts in eff.items()},
        overrides=[
            PermissionOverrideResponse(
                id=o.id,
                user_id=o.user_id,
                module_key=o.module_key,
                action_key=o.action_key,
                effect=o.effect,  # type: ignore[arg-type]
                reason=o.reason,
                expires_at=o.expires_at,
                created_at=o.created_at,
            )
            for o in ovrs
        ],
    )


@router.post("/{user_id}/permissions", response_model=PermissionOverrideResponse, status_code=201)
def set_user_permission_override(
    user_id: UUID,
    payload: PermissionOverrideRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PermissionOverrideResponse:
    _sess, actor = auth
    assert actor.organization_id is not None
    if actor.id == user_id and payload.effect == "grant" and not getattr(
        actor, "is_super_admin", False
    ):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "SELF_ESCALATION_BLOCKED",
                "message": "Users cannot grant themselves additional permissions.",
            },
        )
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    target = db.execute(
        select(User).where(User.id == user_id).where(User.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="Organization member not found.")
    if getattr(target, "is_super_admin", False) and not getattr(actor, "is_super_admin", False):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "SUPER_ADMIN_REQUIRED",
                "message": "Only Super Admin can modify Super Admin overrides.",
            },
        )
    row = db.execute(
        select(UserPermissionOverride)
        .where(UserPermissionOverride.organization_id == actor.organization_id)
        .where(UserPermissionOverride.user_id == user_id)
        .where(UserPermissionOverride.module_key == payload.module_key)
        .where(UserPermissionOverride.action_key == payload.action_key)
    ).scalar_one_or_none()
    if row is None:
        row = UserPermissionOverride(
            id=uuid4(),
            organization_id=actor.organization_id,
            user_id=user_id,
            module_key=payload.module_key,
            action_key=payload.action_key,
            effect=payload.effect,
            reason=payload.reason.strip() if payload.reason else None,
            granted_by_user_id=actor.id,
            expires_at=payload.expires_at,
        )
        db.add(row)
    else:
        row.effect = payload.effect
        row.reason = payload.reason.strip() if payload.reason else None
        row.granted_by_user_id = actor.id
        row.expires_at = payload.expires_at
    revoked = 0
    if payload.effect == "revoke":
        revoked = revoke_all_user_sessions(db, user_id, revoked_at=datetime.now(UTC))
    db.flush()
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="user.permission_override_set",
        target_type="user",
        target_id=str(user_id),
        details={
            "module_key": payload.module_key,
            "action_key": payload.action_key,
            "effect": payload.effect,
            "sessions_revoked": revoked,
        },
    )
    db.commit()
    return PermissionOverrideResponse(
        id=row.id,
        user_id=row.user_id,
        module_key=row.module_key,
        action_key=row.action_key,
        effect=row.effect,  # type: ignore[arg-type]
        reason=row.reason,
        expires_at=row.expires_at,
        created_at=row.created_at,
    )


@router.post("/{user_id}/transfer-super-admin", response_model=dict)
def post_transfer_super_admin(
    user_id: UUID,
    request: Request,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object] | JSONResponse:
    _sess, actor = auth
    try:
        new_sa, revoked = transfer_super_admin(db, actor=actor, target_user_id=user_id)
    except UserMgmtError as err:
        return _err_resp(request, err)
    return {
        "user": _to_response(new_sa).model_dump(mode="json"),
        "sessions_revoked": revoked,
    }


@router.get("/teams", response_model=list[TeamResponse])
def list_teams(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.USERS_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[TeamResponse]:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    teams = list(
        db.execute(select(Team).where(Team.organization_id == actor.organization_id))
        .scalars()
        .all()
    )
    members = list(
        db.execute(select(TeamMember).where(TeamMember.organization_id == actor.organization_id))
        .scalars()
        .all()
    )
    by_team: dict[UUID, list[TeamMemberResponse]] = {}
    for m in members:
        by_team.setdefault(m.team_id, []).append(
            TeamMemberResponse(
                id=m.id,
                team_id=m.team_id,
                user_id=m.user_id,
                team_role=m.team_role,  # type: ignore[arg-type]
            )
        )
    return [
        TeamResponse(
            id=t.id,
            name=t.name,
            description=t.description,
            members=by_team.get(t.id, []),
        )
        for t in teams
    ]


@router.post("/teams", response_model=TeamResponse, status_code=201)
def create_team(
    payload: CreateTeamRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TeamResponse:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    team = Team(
        id=uuid4(),
        organization_id=actor.organization_id,
        name=payload.name.strip(),
        description=payload.description.strip() if payload.description else None,
        created_by_user_id=actor.id,
    )
    db.add(team)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="team.created",
        target_type="team",
        target_id=str(team.id),
        details={"name": team.name},
    )
    db.commit()
    return TeamResponse(id=team.id, name=team.name, description=team.description, members=[])


@router.post("/teams/{team_id}/members", response_model=TeamMemberResponse, status_code=201)
def add_team_member(
    team_id: UUID,
    payload: AddTeamMemberRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TeamMemberResponse:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    team = db.execute(
        select(Team).where(Team.id == team_id).where(Team.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if team is None:
        raise HTTPException(status_code=404, detail="Team not found.")
    member = TeamMember(
        id=uuid4(),
        organization_id=actor.organization_id,
        team_id=team_id,
        user_id=payload.user_id,
        team_role=payload.team_role,
    )
    db.add(member)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="team.member_added",
        target_type="team",
        target_id=str(team_id),
        details={"user_id": str(payload.user_id), "team_role": payload.team_role},
    )
    db.commit()
    return TeamMemberResponse(
        id=member.id,
        team_id=member.team_id,
        user_id=member.user_id,
        team_role=member.team_role,  # type: ignore[arg-type]
    )


@router.post("/visibility", response_model=dict)
def set_record_visibility(
    payload: RecordVisibilityRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, actor = auth
    assert actor.organization_id is not None
    set_tenant_context(db, actor.organization_id, actor_user_id=actor.id, actor_role=actor.role)
    model_cls = HuntCase if payload.entity_type == "hunt_case" else ThreatReport
    rec = db.execute(
        select(model_cls)
        .where(model_cls.id == payload.entity_id)
        .where(model_cls.organization_id == actor.organization_id)
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found.")
    rec.visibility = payload.visibility
    share_id: str | None = None
    if payload.shared_with_user_id or payload.shared_with_team_id:
        share = RecordShare(
            id=uuid4(),
            organization_id=actor.organization_id,
            entity_type=payload.entity_type,
            entity_id=payload.entity_id,
            shared_with_user_id=payload.shared_with_user_id,
            shared_with_team_id=payload.shared_with_team_id,
            access_level=payload.access_level,
            granted_by_user_id=actor.id,
        )
        db.add(share)
        db.flush()
        share_id = str(share.id)
    record_audit_event(
        db,
        organization_id=actor.organization_id,
        actor_user_id=actor.id,
        action="record.visibility_updated",
        target_type=payload.entity_type,
        target_id=str(payload.entity_id),
        details={"visibility": payload.visibility, "share_id": share_id},
    )
    db.commit()
    return {
        "entity_type": payload.entity_type,
        "entity_id": str(payload.entity_id),
        "visibility": payload.visibility,
        "share_id": share_id,
    }
