from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.errors import build_error_payload
from app.core.logging import request_id_ctx
from app.db.models import User, UserSession
from app.modules.audit.schemas import AuditLogEntryResponse, AuditLogPageResponse
from app.modules.audit.service import AuditQueryError, query_audit_logs
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/audit", tags=["Audit Log"])


@router.get("", response_model=AuditLogPageResponse)
def list_audit_events(
    request: Request,
    action: str | None = Query(default=None, max_length=80),
    actor_user_id: UUID | None = Query(default=None),  # noqa: B008
    target_type: str | None = Query(default=None, max_length=64),
    target_id: str | None = Query(default=None, max_length=128),
    date_from: datetime | None = Query(default=None),  # noqa: B008
    date_to: datetime | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.AUDIT_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AuditLogPageResponse | JSONResponse:
    """Read-only, org-scoped, paginated audit log endpoint (admin role required)."""
    _sess, actor = auth
    assert actor.organization_id is not None
    try:
        rows, total = query_audit_logs(
            db,
            organization_id=actor.organization_id,
            actor_user_id=actor.id,
            action=action,
            filter_actor_user_id=actor_user_id,
            target_type=target_type,
            target_id=target_id,
            date_from=date_from,
            date_to=date_to,
            limit=limit,
            offset=offset,
        )
    except AuditQueryError as exc:
        rid = getattr(request.state, "request_id", None) or request_id_ctx.get()
        return JSONResponse(
            status_code=400,
            content=build_error_payload(
                code="INVALID_DATE_RANGE", message=str(exc), request_id=rid
            ),
            headers={"X-Request-ID": rid},
        )

    items = [
        AuditLogEntryResponse(
            id=row.id,
            organization_id=row.organization_id,
            actor_user_id=row.actor_user_id,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            details=safe_details,
            created_at=row.created_at,
        )
        for row, safe_details in rows
    ]
    return AuditLogPageResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )
