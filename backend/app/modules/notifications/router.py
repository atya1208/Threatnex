from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Notification, NotificationRule, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.notifications.schemas import (
    EvaluateResponse,
    NotificationResponse,
    NotificationRuleCreateRequest,
    NotificationRuleResponse,
    NotificationRuleUpdateRequest,
)
from app.modules.notifications.service import (
    create_notification_rule,
    evaluate_notification_rules,
    mark_notification_read,
    update_notification_rule,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/notifications", tags=["Notification Engine"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _rule_to_resp(row: NotificationRule) -> NotificationRuleResponse:
    auth_mode = "bearer_env" if row.channel == "webhook_env" else "none"
    return NotificationRuleResponse(
        id=row.id,
        name=row.name,
        event_type=row.event_type,  # type: ignore[arg-type]
        min_severity=row.min_severity,  # type: ignore[arg-type]
        channel=row.channel,  # type: ignore[arg-type]
        webhook_url=row.webhook_url,
        secret_env_var_name=row.secret_env_var_name,
        secret_configured=is_secret_configured(auth_mode, row.secret_env_var_name),
        is_enabled=row.is_enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _notif_to_resp(row: Notification) -> NotificationResponse:
    return NotificationResponse(
        id=row.id,
        rule_id=row.rule_id,
        event_type=row.event_type,
        severity=row.severity,  # type: ignore[arg-type]
        title=row.title,
        message=row.message,
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        delivery_status=row.delivery_status,
        read_at=row.read_at,
        created_at=row.created_at,
    )


@router.get("/rules", response_model=list[NotificationRuleResponse])
def list_rules(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[NotificationRuleResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(
            select(NotificationRule)
            .where(NotificationRule.organization_id == user.organization_id)
            .order_by(NotificationRule.name.asc())
        )
        .scalars()
        .all()
    )
    return [_rule_to_resp(r) for r in rows]


@router.post(
    "/rules",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_rule(
    payload: NotificationRuleCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NotificationRuleResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rule = create_notification_rule(
        db, org_id=user.organization_id, actor_user_id=user.id, payload=payload
    )
    return _rule_to_resp(rule)


@router.patch("/rules/{rule_id}", response_model=NotificationRuleResponse)
def patch_rule(
    rule_id: UUID,
    payload: NotificationRuleUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NotificationRuleResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rule = update_notification_rule(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        rule_id=rule_id,
        payload=payload,
    )
    return _rule_to_resp(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rule = db.execute(
        select(NotificationRule)
        .where(NotificationRule.id == rule_id)
        .where(NotificationRule.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Notification rule not found.")
    db.delete(rule)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="notifications.rule_deleted",
        target_type="notification_rule",
        target_id=str(rule_id),
        details={"name": rule.name},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/evaluate", response_model=EvaluateResponse)
def post_evaluate(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EvaluateResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rules_eval, created, sent, failed = evaluate_notification_rules(
        db, org_id=user.organization_id, actor_user_id=user.id
    )
    return EvaluateResponse(
        rules_evaluated=rules_eval,
        notifications_created=created,
        webhooks_sent=sent,
        webhooks_failed=failed,
    )


@router.get("", response_model=list[NotificationResponse])
def list_notifications(
    unread_only: bool = Query(default=False),
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=100),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[NotificationResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    q = select(Notification).where(Notification.organization_id == user.organization_id)
    if unread_only:
        q = q.where(Notification.delivery_status == "in_app_unread")
    if severity and severity.strip():
        q = q.where(Notification.severity == severity.strip())
    rows = list(db.execute(q.order_by(Notification.created_at.desc()).limit(limit)).scalars().all())
    return [_notif_to_resp(r) for r in rows]


@router.patch("/{notification_id}/read", response_model=NotificationResponse)
def patch_mark_read(
    notification_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> NotificationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = mark_notification_read(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        notification_id=notification_id,
    )
    return _notif_to_resp(row)


@router.post("/mark-all-read")
def post_mark_all_read(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, int]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    now = datetime.now(UTC)
    rows = list(
        db.execute(
            select(Notification)
            .where(Notification.organization_id == user.organization_id)
            .where(Notification.delivery_status == "in_app_unread")
        )
        .scalars()
        .all()
    )
    for r in rows:
        r.delivery_status = "in_app_read"
        r.read_at = now
        r.read_by_user_id = user.id
    db.commit()
    return {"marked_read": len(rows)}
