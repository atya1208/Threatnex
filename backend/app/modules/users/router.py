from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx
from app.db.models import User, UserSession
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.rbac import Permission, require_permission
from app.modules.users.schemas import (
    ChangeRoleRequest,
    ChangeStatusRequest,
    InviteUserRequest,
    OrgUserResponse,
)
from app.modules.users.service import (
    UserMgmtError,
    change_user_role,
    change_user_status,
    invite_org_user,
    list_org_users,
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
