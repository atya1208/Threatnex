from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import User, UserSession, UserSettings
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session, get_current_session, require_csrf
from app.modules.settings.schemas import UpdateUserSettingsRequest, UserSettingsResponse
from app.modules.users.audit import record_audit_event

router = APIRouter(prefix="/settings", tags=["User Settings"])


def _to_response(record: UserSettings | None) -> UserSettingsResponse:
    if record is None:
        return UserSettingsResponse()
    return UserSettingsResponse(
        theme=record.theme,  # type: ignore[arg-type]
        timezone=record.timezone,
        density=record.density,  # type: ignore[arg-type]
        auto_defang_iocs=record.auto_defang_iocs,
        ai_assistant_enabled=record.ai_assistant_enabled,
        background_effect=record.background_effect,  # type: ignore[arg-type]
        reduced_motion_override=record.reduced_motion_override,  # type: ignore[arg-type]
        preferred_sectors=list(record.preferred_sectors or []),
        preferred_regions=list(record.preferred_regions or []),
    )


@router.get("/me", response_model=UserSettingsResponse)
def get_my_settings(
    auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> UserSettingsResponse:
    _sess, user = auth
    if user.organization_id is None:
        raise HTTPException(status_code=403, detail="Organization context required.")
    set_tenant_context(db, user.organization_id, actor_user_id=user.id)
    record = db.execute(
        select(UserSettings).where(UserSettings.user_id == user.id)
    ).scalar_one_or_none()
    return _to_response(record)


@router.patch("/me", response_model=UserSettingsResponse)
def update_my_settings(
    payload: UpdateUserSettingsRequest,
    auth: tuple[UserSession, User] = Depends(require_csrf),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> UserSettingsResponse:
    _sess, user = auth
    if user.organization_id is None:
        raise HTTPException(status_code=403, detail="Organization context required.")
    set_tenant_context(db, user.organization_id, actor_user_id=user.id)

    record = db.execute(
        select(UserSettings).where(UserSettings.user_id == user.id)
    ).scalar_one_or_none()
    if record is None:
        record = UserSettings(
            user_id=user.id,
            organization_id=user.organization_id,
            theme="dark",
            timezone="UTC",
            density="default",
            auto_defang_iocs=True,
            ai_assistant_enabled=False,
            background_effect="none",
            reduced_motion_override="system",
            preferred_sectors=[],
            preferred_regions=[],
        )
        db.add(record)

    changed: dict[str, object] = {}
    for field in (
        "theme",
        "timezone",
        "density",
        "auto_defang_iocs",
        "ai_assistant_enabled",
        "background_effect",
        "reduced_motion_override",
        "preferred_sectors",
        "preferred_regions",
    ):
        val = getattr(payload, field)
        if val is not None and getattr(record, field) != val:
            setattr(record, field, val)
            changed[field] = val

    db.flush()
    if changed:
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="settings.updated",
            target_type="user_settings",
            target_id=str(user.id),
            details=changed,
        )
    db.commit()
    return _to_response(record)
