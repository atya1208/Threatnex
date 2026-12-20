from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.logging import redact_sensitive
from app.db.models import (
    IntelligenceSource,
    NotificationRule,
    Organization,
    TaxiiConnection,
    User,
)
from app.db.rls import clear_tenant_context, set_tenant_context
from app.db.session import session_scope
from app.modules.feeds.service import ingest_source
from app.modules.notifications.service import evaluate_notification_rules
from app.modules.security.ssrf import ResolverFn, default_dns_resolver
from app.modules.stix_taxii.service import poll_connection_and_import

logger = logging.getLogger("threatnex.cli.scheduler")

VALID_TASKS = ("feeds", "taxii", "notifications", "all")
_DEFAULT_MAX_ITEMS = 25
_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)\S+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|token)\s*[:=]\s*\S+"
)


def sanitize_error(raw: object) -> str:
    """Return a bounded, secret-redacted error summary safe for JSON stdout and logs."""
    text = str(raw)
    # Strip embedded userinfo (user:pass@host) from URLs before generic redaction.
    cleaned = text
    for token in cleaned.split():
        stripped = token.strip(".,;:'\"()[]")
        if "://" in stripped and "@" in stripped:
            try:
                parts = urlsplit(stripped)
                if parts.username or parts.password:
                    host = parts.hostname or ""
                    if parts.port:
                        host = f"{host}:{parts.port}"
                    safe = urlunsplit((parts.scheme, host, parts.path, "", ""))
                    cleaned = cleaned.replace(stripped, safe)
            except Exception:
                cleaned = cleaned.replace(stripped, "[REDACTED_URL]")
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    redacted = redact_sensitive(cleaned)
    final = redacted if isinstance(redacted, str) else str(redacted)
    return final.strip()[:240]


def _is_due(last_run_at: datetime | None, interval_minutes: int, now: datetime) -> bool:
    if last_run_at is None:
        return True
    last_utc = last_run_at if last_run_at.tzinfo is not None else last_run_at.replace(tzinfo=UTC)
    return (now - last_utc) >= timedelta(minutes=max(1, interval_minutes))


def _resolve_org_actor_user_id(db: Session, org_id: UUID) -> UUID | None:
    """Pick an active admin (or active user) in the org for honest audit/FK attribution."""
    admin_id = db.execute(
        select(User.id)
        .where(User.organization_id == org_id)
        .where(User.is_active.is_(True))
        .where(User.role == "admin")
        .order_by(User.created_at.asc())
        .limit(1)
    ).scalar_one_or_none()
    if admin_id is not None:
        return admin_id
    return db.execute(
        select(User.id)
        .where(User.organization_id == org_id)
        .where(User.is_active.is_(True))
        .order_by(User.created_at.asc())
        .limit(1)
    ).scalar_one_or_none()


def _select_target_orgs(db: Session, org_id: UUID | None) -> list[Organization]:
    stmt = select(Organization).order_by(Organization.created_at.asc())
    if org_id is not None:
        stmt = stmt.where(Organization.id == org_id)
    return list(db.execute(stmt).scalars().all())


def _due_shared_sources(db: Session, *, now: datetime, max_items: int) -> list[IntelligenceSource]:
    """Select enabled shared global feeds (organization_id IS NULL) once per run."""
    rows = list(
        db.execute(
            select(IntelligenceSource)
            .where(IntelligenceSource.is_enabled.is_(True))
            .where(IntelligenceSource.organization_id.is_(None))
            .order_by(IntelligenceSource.last_fetched_at.asc().nullsfirst())
        )
        .scalars()
        .all()
    )
    due = [s for s in rows if _is_due(s.last_fetched_at, s.poll_interval_minutes, now)]
    return due[:max_items]


def _due_sources(
    db: Session, org_id: UUID, *, now: datetime, max_items: int
) -> list[IntelligenceSource]:
    """Select enabled org-private feeds strictly scoped to org_id."""
    rows = list(
        db.execute(
            select(IntelligenceSource)
            .where(IntelligenceSource.is_enabled.is_(True))
            .where(IntelligenceSource.organization_id == org_id)
            .order_by(IntelligenceSource.last_fetched_at.asc().nullsfirst())
        )
        .scalars()
        .all()
    )
    due = [s for s in rows if _is_due(s.last_fetched_at, s.poll_interval_minutes, now)]
    return due[:max_items]


def _due_taxii_connections(
    db: Session, org_id: UUID, *, now: datetime, max_items: int
) -> list[TaxiiConnection]:
    rows = list(
        db.execute(
            select(TaxiiConnection)
            .where(TaxiiConnection.organization_id == org_id)
            .where(TaxiiConnection.is_enabled.is_(True))
            .order_by(TaxiiConnection.last_polled_at.asc().nullsfirst())
        )
        .scalars()
        .all()
    )
    due = [c for c in rows if _is_due(c.last_polled_at, c.poll_interval_minutes, now)]
    return due[:max_items]


def _enabled_notification_rules(db: Session, org_id: UUID, *, max_items: int) -> list[UUID]:
    rows = list(
        db.execute(
            select(NotificationRule.id)
            .where(NotificationRule.organization_id == org_id)
            .where(NotificationRule.is_enabled.is_(True))
            .limit(max_items)
        )
        .scalars()
        .all()
    )
    return rows


def run_scheduler(
    db: Session,
    *,
    task: str,
    org_id: UUID | None = None,
    dry_run: bool = False,
    max_items: int = _DEFAULT_MAX_ITEMS,
    now: datetime | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
    tenant_context_setter: Callable[..., None] = set_tenant_context,
    tenant_context_clearer: Callable[[Session], None] = clear_tenant_context,
) -> dict[str, Any]:
    """Execute or dry-run scheduled background tasks strictly per organization."""
    if task not in VALID_TASKS:
        raise ValueError(f"Unsupported task '{task}'. Choose from {VALID_TASKS}.")
    if max_items < 1 or max_items > 200:
        raise ValueError("max_items must be between 1 and 200.")

    run_at = now or datetime.now(UTC)
    run_feeds = task in ("feeds", "all")
    run_taxii = task in ("taxii", "all")
    run_notifications = task in ("notifications", "all")

    orgs = _select_target_orgs(db, org_id)
    summary: dict[str, Any] = {
        "task": task,
        "dry_run": dry_run,
        "max_items": max_items,
        "started_at": run_at.isoformat(),
        "orgs_total": len(orgs),
        "orgs_ok": 0,
        "orgs_failed": 0,
        "shared_feeds": {"due": 0, "processed": 0, "created": 0, "failed": 0, "errors": []},
        "results": [],
    }

    # Process shared global feeds (organization_id IS NULL) at most ONCE per full run
    # rather than repeating them inside every organization's loop (GAP-02).
    if run_feeds and org_id is None and orgs:
        shared_org = orgs[0]
        try:
            tenant_context_setter(db, shared_org.id, actor_role="admin")
            shared_due = _due_shared_sources(db, now=run_at, max_items=max_items)
            summary["shared_feeds"]["due"] = len(shared_due)
            if not dry_run and shared_due:
                shared_actor = _resolve_org_actor_user_id(db, shared_org.id)
                if shared_actor is None:
                    summary["shared_feeds"]["errors"].append("no_active_org_user_for_shared_feeds")
                    summary["shared_feeds"]["failed"] += len(shared_due)
                else:
                    for src in shared_due:
                        try:
                            tenant_context_setter(
                                db,
                                shared_org.id,
                                actor_user_id=shared_actor,
                                actor_role="admin",
                            )
                            run = ingest_source(
                                db,
                                src,
                                actor_user_id=shared_actor,
                                actor_org_id=shared_org.id,
                                transport=transport,
                                resolver=resolver,
                            )
                            summary["shared_feeds"]["processed"] += 1
                            summary["shared_feeds"]["created"] += run.items_created
                            if run.status != "ok":
                                summary["shared_feeds"]["failed"] += 1
                        except Exception as exc:
                            db.rollback()
                            summary["shared_feeds"]["failed"] += 1
                            summary["shared_feeds"]["errors"].append(
                                f"shared_feed[{src.id}]: {sanitize_error(exc)}"
                            )
        except Exception as exc:
            db.rollback()
            summary["shared_feeds"]["errors"].append(sanitize_error(exc))
            logger.warning("scheduler shared_feeds failed error=%s", sanitize_error(exc))
        finally:
            try:
                tenant_context_clearer(db)
            except Exception:
                db.rollback()

    for org in orgs:
        org_result: dict[str, Any] = {
            "organization_id": str(org.id),
            "status": "ok",
            "feeds": {"due": 0, "processed": 0, "created": 0, "failed": 0},
            "taxii": {"due": 0, "processed": 0, "failed": 0},
            "notifications": {"enabled_rules": 0, "evaluated": 0, "created": 0, "failed": 0},
            "errors": [],
        }
        try:
            # Always bind transaction-local RLS context before any org-scoped query/write.
            tenant_context_setter(db, org.id, actor_role="admin")

            actor_user_id: UUID | None = None
            if not dry_run:
                actor_user_id = _resolve_org_actor_user_id(db, org.id)

            if run_feeds:
                due_sources = _due_sources(db, org.id, now=run_at, max_items=max_items)
                org_result["feeds"]["due"] = len(due_sources)
                if not dry_run:
                    if actor_user_id is None:
                        org_result["errors"].append("no_active_org_user_for_feeds")
                    else:
                        for src in due_sources:
                            try:
                                # Re-bind RLS context because ingest_source commits per source.
                                tenant_context_setter(
                                    db,
                                    org.id,
                                    actor_user_id=actor_user_id,
                                    actor_role="admin",
                                )
                                run = ingest_source(
                                    db,
                                    src,
                                    actor_user_id=actor_user_id,
                                    actor_org_id=org.id,
                                    transport=transport,
                                    resolver=resolver,
                                )
                                org_result["feeds"]["processed"] += 1
                                org_result["feeds"]["created"] += run.items_created
                                if run.status != "ok":
                                    org_result["feeds"]["failed"] += 1
                            except Exception as exc:
                                db.rollback()
                                org_result["feeds"]["failed"] += 1
                                org_result["errors"].append(
                                    f"feed[{src.id}]: {sanitize_error(exc)}"
                                )

            if run_taxii:
                due_conns = _due_taxii_connections(db, org.id, now=run_at, max_items=max_items)
                org_result["taxii"]["due"] = len(due_conns)
                if not dry_run:
                    if actor_user_id is None:
                        org_result["errors"].append("no_active_org_user_for_taxii")
                    else:
                        for conn in due_conns:
                            try:
                                tenant_context_setter(
                                    db,
                                    org.id,
                                    actor_user_id=actor_user_id,
                                    actor_role="admin",
                                )
                                poll_connection_and_import(
                                    db,
                                    org_id=org.id,
                                    actor_user_id=actor_user_id,
                                    connection_id=conn.id,
                                    transport=transport,
                                )
                                org_result["taxii"]["processed"] += 1
                            except Exception as exc:
                                db.rollback()
                                org_result["taxii"]["failed"] += 1
                                org_result["errors"].append(
                                    f"taxii[{conn.id}]: {sanitize_error(exc)}"
                                )

            if run_notifications:
                rule_ids = _enabled_notification_rules(db, org.id, max_items=max_items)
                org_result["notifications"]["enabled_rules"] = len(rule_ids)
                if not dry_run and rule_ids:
                    if actor_user_id is None:
                        org_result["errors"].append("no_active_org_user_for_notifications")
                    else:
                        try:
                            tenant_context_setter(
                                db,
                                org.id,
                                actor_user_id=actor_user_id,
                                actor_role="admin",
                            )
                            evaluated, created, _sent, failed = evaluate_notification_rules(
                                db,
                                org_id=org.id,
                                actor_user_id=actor_user_id,
                                transport=transport,
                            )
                            org_result["notifications"]["evaluated"] = evaluated
                            org_result["notifications"]["created"] = created
                            org_result["notifications"]["failed"] = failed
                        except Exception as exc:
                            db.rollback()
                            org_result["notifications"]["failed"] += 1
                            org_result["errors"].append(f"notifications: {sanitize_error(exc)}")

            if org_result["errors"]:
                org_result["status"] = "partial_error"
                summary["orgs_failed"] += 1
            else:
                summary["orgs_ok"] += 1
        except Exception as exc:
            db.rollback()
            org_result["status"] = "error"
            org_result["errors"].append(sanitize_error(exc))
            summary["orgs_failed"] += 1
            logger.warning(
                "scheduler org failed org_id=%s task=%s error=%s",
                org.id,
                task,
                sanitize_error(exc),
            )
        finally:
            try:
                tenant_context_clearer(db)
            except Exception:
                db.rollback()

        summary["results"].append(org_result)

    summary["finished_at"] = datetime.now(UTC).isoformat()
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli.scheduler",
        description="THREATNEX zero-infrastructure CLI scheduler (RLS-safe, no Redis/Celery).",
    )
    parser.add_argument(
        "--task",
        required=True,
        choices=VALID_TASKS,
        help="Task to inspect or execute: feeds, taxii, notifications, or all.",
    )
    parser.add_argument(
        "--org-id",
        type=UUID,
        default=None,
        help="Optional organization UUID to restrict execution to a single tenant.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect due records only; zero DB mutations and zero outbound HTTP requests.",
    )
    parser.add_argument(
        "--max-items",
        type=int,
        default=_DEFAULT_MAX_ITEMS,
        help="Maximum due feeds/connections/rules processed per organization (1..200).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.max_items < 1 or args.max_items > 200:
        print(
            json.dumps({"error": "max-items must be between 1 and 200"}),
            file=sys.stderr,
        )
        return 2

    settings = Settings()
    if not settings.database_configured:
        print(
            json.dumps({"error": "DATABASE_URL is not configured."}),
            file=sys.stderr,
        )
        return 2

    db_manager = DatabaseManager(settings)
    db_manager.initialize()
    try:
        with session_scope(db_manager) as db:
            summary = run_scheduler(
                db,
                task=args.task,
                org_id=args.org_id,
                dry_run=args.dry_run,
                max_items=args.max_items,
            )
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0 if summary["orgs_failed"] == 0 else 1
    except Exception as exc:
        print(json.dumps({"error": sanitize_error(exc)}), file=sys.stderr)
        return 1
    finally:
        db_manager.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
