from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from fastapi import Depends, HTTPException

from app.db.models import User, UserSession
from app.modules.auth.dependencies import get_current_session, require_csrf
from app.modules.users.granular_rbac import has_module_action, resolve_effective_permissions

__all__ = [
    "Permission",
    "ROLE_PERMISSIONS",
    "Role",
    "has_module_action",
    "has_permission",
    "require_permission",
    "resolve_effective_permissions",
]


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(StrEnum):
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"
    AUDIT_READ = "audit:read"
    INTEL_READ = "intel:read"
    CASES_MANAGE = "cases:manage"


ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    Role.ADMIN.value: frozenset(
        {
            Permission.USERS_READ,
            Permission.USERS_MANAGE,
            Permission.AUDIT_READ,
            Permission.INTEL_READ,
            Permission.CASES_MANAGE,
        }
    ),
    Role.ANALYST.value: frozenset(
        {
            Permission.USERS_READ,
            Permission.INTEL_READ,
            Permission.CASES_MANAGE,
        }
    ),
    Role.VIEWER.value: frozenset({Permission.INTEL_READ}),
}


def has_permission(role: str | None, permission: Permission) -> bool:
    """Fail-closed RBAC check: unknown/missing roles grant zero permissions."""
    if not role:
        return False
    return permission in ROLE_PERMISSIONS.get(role.strip().lower(), frozenset())


def require_permission(
    permission: Permission,
    *,
    enforce_csrf: bool = False,
) -> Callable[..., tuple[UserSession, User]]:
    """Build a FastAPI dependency enforcing authentication, optional CSRF, and RBAC."""
    auth_dep = require_csrf if enforce_csrf else get_current_session

    def _checker(
        auth: tuple[UserSession, User] = Depends(auth_dep),  # noqa: B008
    ) -> tuple[UserSession, User]:
        _sess, user = auth
        if user.organization_id is None:
            raise HTTPException(status_code=403, detail="Organization context required.")
        if not has_permission(user.role, permission):
            raise HTTPException(status_code=403, detail="Insufficient permissions.")
        return auth

    return _checker
