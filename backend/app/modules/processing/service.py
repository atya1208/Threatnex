from __future__ import annotations

import time
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import ContentProcessingRun, IntelligenceItem
from app.modules.processing.normalizer import process_content
from app.modules.users.audit import record_audit_event

_MAX_ERROR_LEN = 500


def _safe_error(exc: Exception) -> str:
    redacted = redact_sensitive(f"{type(exc).__name__}: {exc}")
    text = redacted if isinstance(redacted, str) else str(redacted)
    return text.strip()[:_MAX_ERROR_LEN]


def apply_processing_to_item(item: IntelligenceItem) -> None:
    """Process one item strictly into derived metadata columns (provenance untouched)."""
    result = process_content(item.title, item.summary)
    item.normalized_title = result.normalized_title
    item.cleaned_text = result.cleaned_text
    item.normalized_fingerprint = result.normalized_fingerprint
    item.extracted_iocs = result.extracted_iocs
    item.mitre_techniques = result.mitre_techniques
    item.word_count = result.word_count
    # Merge newly extracted CVEs cleanly without removing existing ones
    merged_cves = sorted({*(c.upper() for c in (item.cve_ids or [])), *result.cve_ids})
    item.cve_ids = merged_cves
    item.processing_status = "processed"
    item.processor_version = result.processor_version
    item.processed_at = datetime.now(UTC)


def run_batch_processing(
    db: Session,
    *,
    actor_user_id: UUID,
    actor_org_id: UUID,
    is_admin: bool,
    reprocess_all: bool = False,
) -> ContentProcessingRun:
    started_at = datetime.now(UTC)
    t0 = time.monotonic()

    scope_filter = (
        or_(
            IntelligenceItem.organization_id.is_(None),
            IntelligenceItem.organization_id == actor_org_id,
        )
        if is_admin
        else IntelligenceItem.organization_id == actor_org_id
    )
    conditions = [scope_filter]
    if not reprocess_all:
        conditions.append(IntelligenceItem.processing_status != "processed")

    items = list(db.execute(select(IntelligenceItem).where(*conditions).limit(500)).scalars().all())

    scanned = len(items)
    processed = 0
    failed = 0
    first_error: str | None = None

    for item in items:
        try:
            apply_processing_to_item(item)
            processed += 1
        except Exception as exc:
            item.processing_status = "failed"
            failed += 1
            if first_error is None:
                first_error = _safe_error(exc)

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))
    status = "ok" if failed == 0 else ("partial" if processed > 0 else "error")

    run = ContentProcessingRun(
        organization_id=None if is_admin else actor_org_id,
        triggered_by_user_id=actor_user_id,
        mode="reprocess_all" if reprocess_all else "pending",
        status=status,
        items_scanned=scanned,
        items_processed=processed,
        items_failed=failed,
        duration_ms=duration_ms,
        error_message=first_error,
        started_at=started_at,
        finished_at=finished_at,
    )
    db.add(run)
    db.flush()

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="processing.run_completed",
        target_type="content_processing_run",
        target_id=str(run.id),
        details={
            "mode": run.mode,
            "status": run.status,
            "items_scanned": scanned,
            "items_processed": processed,
            "items_failed": failed,
        },
    )
    db.commit()
    db.refresh(run)
    return run
