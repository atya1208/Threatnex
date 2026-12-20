from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    AIAssistantRun,
    CertInAdvisory,
    EntityCorrelation,
    IntelligenceSource,
    Notification,
    NotificationRule,
    StixExchangeRun,
    Vulnerability,
)
from app.modules.enrichment.adapter_base import resolve_secret_from_env
from app.modules.notifications.schemas import (
    NotificationRuleCreateRequest,
    NotificationRuleUpdateRequest,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.users.audit import record_audit_event

_SEV_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def validate_webhook_url(raw_url: str | None, *, resolve_dns: bool = False) -> str | None:
    if not raw_url or not raw_url.strip():
        return None
    cleaned = raw_url.strip()
    if not cleaned.startswith("https://"):
        raise ValueError("Webhook URL must use https:// scheme.")
    try:
        return validate_outbound_url(cleaned, resolve_dns=resolve_dns).url
    except SSRFBlockedError as exc:
        raise ValueError(f"Webhook URL blocked by SSRF guard: {exc}") from None


def sign_webhook_payload(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def create_notification_rule(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: NotificationRuleCreateRequest,
) -> NotificationRule:
    safe_url: str | None = None
    if payload.channel == "webhook_env":
        if not payload.webhook_url:
            raise HTTPException(
                status_code=422, detail="webhook_url is required when channel='webhook_env'."
            )
        try:
            safe_url = validate_webhook_url(payload.webhook_url, resolve_dns=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None

    dup = db.execute(
        select(NotificationRule)
        .where(NotificationRule.organization_id == org_id)
        .where(NotificationRule.name == payload.name)
    ).scalar_one_or_none()
    if dup is not None:
        raise HTTPException(status_code=409, detail="Notification rule name already exists.")

    rule = NotificationRule(
        id=uuid4(),
        organization_id=org_id,
        name=payload.name,
        event_type=payload.event_type,
        min_severity=payload.min_severity,
        channel=payload.channel,
        webhook_url=safe_url,
        secret_env_var_name=payload.secret_env_var_name,
        is_enabled=payload.is_enabled,
        created_by_user_id=actor_user_id,
    )
    db.add(rule)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="notifications.rule_created",
        target_type="notification_rule",
        target_id=str(rule.id),
        details={"name": rule.name, "event_type": rule.event_type, "channel": rule.channel},
    )
    db.commit()
    return rule


def update_notification_rule(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    rule_id: UUID,
    payload: NotificationRuleUpdateRequest,
) -> NotificationRule:
    rule = db.execute(
        select(NotificationRule)
        .where(NotificationRule.id == rule_id)
        .where(NotificationRule.organization_id == org_id)
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Notification rule not found.")

    if payload.webhook_url is not None:
        try:
            rule.webhook_url = validate_webhook_url(payload.webhook_url, resolve_dns=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    if payload.name is not None:
        rule.name = payload.name.strip()
    if payload.min_severity is not None:
        rule.min_severity = payload.min_severity
    if payload.channel is not None:
        rule.channel = payload.channel
    if payload.secret_env_var_name is not None:
        rule.secret_env_var_name = payload.secret_env_var_name
    if payload.is_enabled is not None:
        rule.is_enabled = payload.is_enabled

    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="notifications.rule_updated",
        target_type="notification_rule",
        target_id=str(rule.id),
        details={"is_enabled": rule.is_enabled, "channel": rule.channel},
    )
    db.commit()
    return rule


def _collect_event_candidates(db: Session, org_id: UUID, event_type: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if event_type == "critical_certin":
        rows = (
            db.execute(
                select(CertInAdvisory)
                .where(
                    or_(
                        CertInAdvisory.organization_id.is_(None),
                        CertInAdvisory.organization_id == org_id,
                    )
                )
                .where(CertInAdvisory.severity.in_(("critical", "high")))
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": r.severity,
                    "title": f"CERT-In {r.advisory_id}: {r.title[:140]}",
                    "message": f"Severity: {r.severity}. Advisory {r.advisory_id} requires triage.",
                    "entity_type": "certin_advisory",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "kev_vuln":
        rows = (
            db.execute(
                select(Vulnerability)
                .where(
                    or_(
                        Vulnerability.organization_id.is_(None),
                        Vulnerability.organization_id == org_id,
                    )
                )
                .where(Vulnerability.is_kev.is_(True))
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": "critical" if r.severity == "critical" else "high",
                    "title": f"KEV Vulnerability: {r.cve_id}",
                    "message": f"{r.cve_id} — {r.title[:160]} (Known Exploited Vulnerability).",
                    "entity_type": "vulnerability",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "high_risk_ioc":
        rows = (
            db.execute(
                select(IOC)
                .where(IOC.organization_id == org_id)
                .where(IOC.severity.in_(("high", "critical")))
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": r.severity,
                    "title": f"High-Risk IOC: {r.defanged_value[:140]}",
                    "message": f"Type {r.ioc_type}, severity {r.severity}, source {r.source_name}.",
                    "entity_type": "ioc",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "failing_source":
        rows = (
            db.execute(
                select(IntelligenceSource)
                .where(
                    or_(
                        IntelligenceSource.organization_id.is_(None),
                        IntelligenceSource.organization_id == org_id,
                    )
                )
                .where(IntelligenceSource.last_status.in_(("error", "rate_limited")))
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": "medium",
                    "title": f"Failing Source: {r.name[:140]}",
                    "message": f"Source status is '{r.last_status}'. Check feed health.",
                    "entity_type": "intelligence_source",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "ai_draft_pending":
        rows = (
            db.execute(
                select(AIAssistantRun)
                .where(AIAssistantRun.organization_id == org_id)
                .where(AIAssistantRun.review_status == "draft_unreviewed")
                .where(AIAssistantRun.status.in_(("completed", "fallback_offline")))
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": "info",
                    "title": f"AI Draft Pending Review: {r.task_type}",
                    "message": f"Run {r.id} ({r.model_used or r.provider_key}) awaits review.",
                    "entity_type": "ai_assistant_run",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "stix_poll_error":
        rows = (
            db.execute(
                select(StixExchangeRun)
                .where(StixExchangeRun.organization_id == org_id)
                .where(StixExchangeRun.direction == "taxii_poll")
                .where(StixExchangeRun.status == "error")
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": "medium",
                    "title": "TAXII 2.1 Poll Error",
                    "message": f"Poll run {r.id} failed: {r.error_summary or 'error'}",
                    "entity_type": "stix_exchange_run",
                    "entity_id": str(r.id),
                }
            )
    elif event_type == "correlation_confirmed":
        rows = (
            db.execute(
                select(EntityCorrelation)
                .where(
                    or_(
                        EntityCorrelation.organization_id.is_(None),
                        EntityCorrelation.organization_id == org_id,
                    )
                )
                .where(EntityCorrelation.review_status == "confirmed")
                .limit(20)
            )
            .scalars()
            .all()
        )
        for r in rows:
            items.append(
                {
                    "severity": "medium",
                    "title": f"Confirmed Correlation: {r.left_label_snapshot[:80]}",
                    "message": f"{r.left_label_snapshot} <-> {r.right_label_snapshot}",
                    "entity_type": "entity_correlation",
                    "entity_id": str(r.id),
                }
            )
    return items


def evaluate_notification_rules(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    transport: httpx.BaseTransport | None = None,
) -> tuple[int, int, int, int]:
    rules = list(
        db.execute(
            select(NotificationRule)
            .where(NotificationRule.organization_id == org_id)
            .where(NotificationRule.is_enabled.is_(True))
        )
        .scalars()
        .all()
    )
    existing_keys = {
        (n.rule_id, n.event_type, n.entity_id)
        for n in db.execute(select(Notification).where(Notification.organization_id == org_id))
        .scalars()
        .all()
    }

    created = 0
    webhooks_sent = 0
    webhooks_failed = 0

    for rule in rules:
        min_rank = _SEV_RANK.get(rule.min_severity, 0)
        candidates = _collect_event_candidates(db, org_id, rule.event_type)
        for cand in candidates:
            if _SEV_RANK.get(cand["severity"], 0) < min_rank:
                continue
            dedup_key = (rule.id, rule.event_type, cand["entity_id"])
            if dedup_key in existing_keys:
                continue

            delivery = "in_app_unread"
            if rule.channel == "webhook_env" and rule.webhook_url:
                try:
                    safe_url = validate_webhook_url(
                        rule.webhook_url, resolve_dns=(transport is None)
                    )
                    secret = resolve_secret_from_env(rule.secret_env_var_name)
                    if not safe_url or not secret:
                        raise ValueError("Webhook URL or secret env var missing.")
                    body = json.dumps(
                        {
                            "event_type": rule.event_type,
                            "severity": cand["severity"],
                            "title": cand["title"],
                            "message": cand["message"],
                            "entity_type": cand["entity_type"],
                            "entity_id": cand["entity_id"],
                        }
                    ).encode("utf-8")
                    sig = sign_webhook_payload(secret, body)
                    with httpx.Client(
                        timeout=8, follow_redirects=False, transport=transport
                    ) as client:
                        resp = client.post(
                            safe_url,
                            content=body,
                            headers={
                                "Content-Type": "application/json",
                                "X-THREATNEX-Signature": sig,
                            },
                        )
                    if 200 <= resp.status_code < 300:
                        delivery = "webhook_sent"
                        webhooks_sent += 1
                    else:
                        delivery = "webhook_failed"
                        webhooks_failed += 1
                except Exception:
                    delivery = "webhook_failed"
                    webhooks_failed += 1

            notif = Notification(
                id=uuid4(),
                organization_id=org_id,
                rule_id=rule.id,
                event_type=rule.event_type,
                severity=cand["severity"],
                title=cand["title"][:200],
                message=cand["message"],
                entity_type=cand["entity_type"],
                entity_id=cand["entity_id"],
                delivery_status=delivery,
            )
            db.add(notif)
            existing_keys.add(dedup_key)
            created += 1

    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="notifications.evaluated",
        target_type="notification",
        target_id=str(org_id),
        details={
            "rules_evaluated": len(rules),
            "notifications_created": created,
            "webhooks_sent": webhooks_sent,
            "webhooks_failed": webhooks_failed,
        },
    )
    db.commit()
    return len(rules), created, webhooks_sent, webhooks_failed


def mark_notification_read(
    db: Session, *, org_id: UUID, actor_user_id: UUID, notification_id: UUID
) -> Notification:
    notif = db.execute(
        select(Notification)
        .where(Notification.id == notification_id)
        .where(Notification.organization_id == org_id)
    ).scalar_one_or_none()
    if notif is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    notif.delivery_status = "in_app_read"
    notif.read_at = datetime.now(UTC)
    notif.read_by_user_id = actor_user_id
    db.commit()
    return notif
