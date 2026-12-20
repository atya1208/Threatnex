from __future__ import annotations

import time
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import CorrelationRun, IntelligenceCorrelation, IntelligenceItem
from app.modules.correlation.detector import detect_correlations
from app.modules.users.audit import record_audit_event

_MAX_ERROR_LEN = 500


def _safe_error(exc: Exception) -> str:
    redacted = redact_sensitive(f"{type(exc).__name__}: {exc}")
    text = redacted if isinstance(redacted, str) else str(redacted)
    return text.strip()[:_MAX_ERROR_LEN]


def run_correlation_job(
    db: Session,
    *,
    actor_user_id: UUID,
    actor_org_id: UUID,
    is_admin: bool,
    scope: str = "org",
    max_items: int = 250,
) -> CorrelationRun:
    """Run deterministic deduplication & correlation without mutating intelligence_items."""
    started_at = datetime.now(UTC)
    t0 = time.monotonic()

    effective_scope = "all" if (scope == "all" and is_admin) else "org"
    links_created = 0
    links_updated = 0
    exact_duplicates_found = 0
    items_compared = 0
    status = "ok"
    error_message: str | None = None

    try:
        items_stmt = (
            select(IntelligenceItem)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == actor_org_id,
                )
            )
            .order_by(IntelligenceItem.collected_at.desc(), IntelligenceItem.id.desc())
            .limit(max_items)
        )
        items = list(db.execute(items_stmt).scalars().all())
        items_compared = len(items)

        detected = detect_correlations(items)
        # org scope strictly emits links where at least one side belongs to actor_org_id
        if effective_scope == "org":
            detected = [d for d in detected if d.organization_id == actor_org_id]

        existing_rows = list(
            db.execute(
                select(IntelligenceCorrelation).where(
                    or_(
                        IntelligenceCorrelation.organization_id.is_(None),
                        IntelligenceCorrelation.organization_id == actor_org_id,
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_map: dict[tuple[UUID | None, UUID, UUID], IntelligenceCorrelation] = {
            (row.organization_id, row.left_item_id, row.right_item_id): row for row in existing_rows
        }

        for link in detected:
            if link.relation_type == "exact_duplicate":
                exact_duplicates_found += 1
            key = (link.organization_id, link.left_item_id, link.right_item_id)
            existing = existing_map.get(key)
            if existing is None:
                db.add(
                    IntelligenceCorrelation(
                        organization_id=link.organization_id,
                        left_item_id=link.left_item_id,
                        right_item_id=link.right_item_id,
                        relation_type=link.relation_type,
                        similarity_score=link.similarity_score,
                        match_reasons=link.match_reasons,
                        review_status="auto_detected",
                        epistemic_label="hypothesis",
                        detector_version=link.detector_version,
                    )
                )
                links_created += 1
            else:
                # Idempotent refresh: preserve analyst confirmed/dismissed & epistemic label
                existing.relation_type = link.relation_type
                existing.similarity_score = link.similarity_score
                existing.match_reasons = link.match_reasons
                existing.detector_version = link.detector_version
                links_updated += 1
    except Exception as exc:
        status = "error"
        error_message = _safe_error(exc)

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))

    run = CorrelationRun(
        organization_id=None if (effective_scope == "all" and is_admin) else actor_org_id,
        triggered_by_user_id=actor_user_id,
        scope=effective_scope,
        status=status,
        items_compared=items_compared,
        links_created=links_created,
        links_updated=links_updated,
        exact_duplicates_found=exact_duplicates_found,
        duration_ms=duration_ms,
        error_message=error_message,
        started_at=started_at,
        finished_at=finished_at,
    )
    db.add(run)
    db.flush()

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="correlation.run_completed",
        target_type="correlation_run",
        target_id=str(run.id),
        details={
            "scope": effective_scope,
            "status": status,
            "items_compared": items_compared,
            "links_created": links_created,
            "links_updated": links_updated,
            "exact_duplicates_found": exact_duplicates_found,
        },
    )
    db.commit()
    db.refresh(run)
    return run
