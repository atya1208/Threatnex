from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.core.licensing import get_active_license_status, set_active_license_token
from app.db.models import User, UserSession
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/license", tags=["Offline Licensing"])


class LicenseActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    license_token: str = Field(min_length=10, max_length=8192)


@router.get("/status")
def license_status(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    """Return current offline Ed25519 license status (no private secrets exposed)."""
    return get_active_license_status()


@router.post("/activate")
def activate_license(
    payload: LicenseActivateRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
) -> dict[str, Any]:
    """Admin-only offline license key activation."""
    try:
        return set_active_license_token(payload.license_token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
