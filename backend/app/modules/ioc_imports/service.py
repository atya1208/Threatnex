from __future__ import annotations

import csv
import io
import time
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import IOC, IOCImportBatch, IOCImportItem
from app.modules.bookmarks.schemas import normalize_tags
from app.modules.ioc_classification.service import apply_classification_to_ioc
from app.modules.ioc_imports.parser import (
    BatchParseError,
    parse_bulk_payload,
    resolve_and_validate_row,
)
from app.modules.ioc_imports.schemas import (
    BulkImportPreviewResponse,
    BulkImportRequest,
    PreviewRowResult,
    PreviewSummary,
)
from app.modules.iocs.validator import IOCValidationError, neutralize_csv_cell
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.users.audit import record_audit_event


def _validate_ref_url(raw_url: str | None, *, label: str = "source_reference_url") -> str | None:
    if raw_url is None:
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    try:
        return validate_outbound_url(cleaned, resolve_dns=False).url
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"{label} rejected by SSRF guard: {exc}",
        ) from None


def preview_bulk_import(
    db: Session,
    *,
    payload: BulkImportRequest,
    actor_org_id: UUID,
) -> BulkImportPreviewResponse:
    """Stateless dry-run validation of TXT/CSV batch (zero DB writes)."""
    _validate_ref_url(payload.source_reference_url)
    try:
        parsed_rows = parse_bulk_payload(payload.input_format, payload.content)
    except BatchParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    existing_keys = {
        (row.ioc_type, row.normalized_value)
        for row in db.execute(select(IOC).where(IOC.organization_id == actor_org_id))
        .scalars()
        .all()
    }
    seen_in_batch: set[tuple[str, str]] = set()

    results: list[PreviewRowResult] = []
    would_create = 0
    would_merge = 0
    duplicates = 0
    invalid = 0

    for row in parsed_rows:
        try:
            if row.source_reference_url:
                _validate_ref_url(row.source_reference_url, label="Row source_reference_url")
            ioc_type, norm_val, defang_val = resolve_and_validate_row(row)
        except (IOCValidationError, HTTPException) as exc:
            err_msg = exc.detail if isinstance(exc, HTTPException) else str(exc)
            invalid += 1
            results.append(
                PreviewRowResult(
                    row_number=row.row_number,
                    raw_value=row.raw_value,
                    detected_ioc_type=row.explicit_ioc_type,
                    normalized_value=None,
                    defanged_value=None,
                    item_status="invalid",
                    error_message=str(err_msg)[:500],
                )
            )
            continue

        key = (ioc_type, norm_val)
        if key in existing_keys or key in seen_in_batch:
            if payload.on_duplicate == "merge_sighting":
                would_merge += 1
                st = "merged"
            else:
                duplicates += 1
                st = "duplicate"
            results.append(
                PreviewRowResult(
                    row_number=row.row_number,
                    raw_value=row.raw_value,
                    detected_ioc_type=ioc_type,
                    normalized_value=norm_val,
                    defanged_value=defang_val,
                    item_status=st,  # type: ignore[arg-type]
                    error_message="Duplicate indicator (already exists or repeated in batch).",
                )
            )
        else:
            seen_in_batch.add(key)
            would_create += 1
            results.append(
                PreviewRowResult(
                    row_number=row.row_number,
                    raw_value=row.raw_value,
                    detected_ioc_type=ioc_type,
                    normalized_value=norm_val,
                    defanged_value=defang_val,
                    item_status="created",
                    error_message=None,
                )
            )

    return BulkImportPreviewResponse(
        input_format=payload.input_format,
        summary=PreviewSummary(
            total_rows=len(parsed_rows),
            would_create=would_create,
            would_merge=would_merge,
            duplicates=duplicates,
            invalid=invalid,
        ),
        rows=results,
    )


def execute_bulk_import(
    db: Session,
    *,
    payload: BulkImportRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> tuple[IOCImportBatch, list[IOCImportItem]]:
    """Persist bulk IOC import batch and per-row outcomes safely (reusing M19 rules)."""
    safe_default_ref = _validate_ref_url(payload.source_reference_url)
    try:
        parsed_rows = parse_bulk_payload(payload.input_format, payload.content)
    except BatchParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    started_at = datetime.now(UTC)
    t0 = time.monotonic()

    batch = IOCImportBatch(
        organization_id=actor_org_id,
        created_by_user_id=actor_user_id,
        source_name=payload.source_name,
        source_reference_url=safe_default_ref,
        input_format=payload.input_format,
        filename=payload.filename.strip()[:255] if payload.filename else None,
        on_duplicate=payload.on_duplicate,
        default_severity=payload.default_severity,
        default_confidence=payload.default_confidence,
        default_classification=payload.default_classification,
        default_epistemic_label=payload.default_epistemic_label,
        default_tags=payload.default_tags,
        status="processing",
        total_rows=len(parsed_rows),
        pending_count=len(parsed_rows),
        started_at=started_at,
    )
    db.add(batch)
    db.flush()

    existing_iocs = list(
        db.execute(select(IOC).where(IOC.organization_id == actor_org_id)).scalars().all()
    )
    ioc_map: dict[tuple[str, str], IOC] = {
        (row.ioc_type, row.normalized_value): row for row in existing_iocs
    }

    created_count = 0
    merged_count = 0
    duplicate_count = 0
    invalid_count = 0
    failed_count = 0
    persisted_items: list[IOCImportItem] = []

    for row in parsed_rows:
        try:
            row_ref = (
                _validate_ref_url(row.source_reference_url, label="Row source_reference_url")
                if row.source_reference_url
                else safe_default_ref
            )
            ioc_type, norm_val, defang_val = resolve_and_validate_row(row)
        except (IOCValidationError, HTTPException) as exc:
            err_msg = exc.detail if isinstance(exc, HTTPException) else str(exc)
            invalid_count += 1
            item_rec = IOCImportItem(
                organization_id=actor_org_id,
                batch_id=batch.id,
                row_number=row.row_number,
                raw_value=row.raw_value,
                detected_ioc_type=row.explicit_ioc_type,
                normalized_value=None,
                defanged_value=None,
                item_status="invalid",
                error_message=str(err_msg)[:500],
                ioc_id=None,
            )
            db.add(item_rec)
            persisted_items.append(item_rec)
            continue

        key = (ioc_type, norm_val)
        row_tags = normalize_tags([*payload.default_tags, *row.tags])
        existing = ioc_map.get(key)

        try:
            if existing is not None:
                if payload.on_duplicate == "merge_sighting":
                    existing.sighting_count = int(existing.sighting_count) + 1
                    existing.last_seen_at = datetime.now(UTC)
                    existing.tags = normalize_tags([*(existing.tags or []), *row_tags])
                    merged_count += 1
                    item_rec = IOCImportItem(
                        organization_id=actor_org_id,
                        batch_id=batch.id,
                        row_number=row.row_number,
                        raw_value=row.raw_value,
                        detected_ioc_type=ioc_type,
                        normalized_value=norm_val,
                        defanged_value=defang_val,
                        item_status="merged",
                        error_message=None,
                        ioc_id=existing.id,
                    )
                else:
                    duplicate_count += 1
                    item_rec = IOCImportItem(
                        organization_id=actor_org_id,
                        batch_id=batch.id,
                        row_number=row.row_number,
                        raw_value=row.raw_value,
                        detected_ioc_type=ioc_type,
                        normalized_value=norm_val,
                        defanged_value=defang_val,
                        item_status="duplicate",
                        error_message="Skipped duplicate IOC (existing or repeated in batch).",
                        ioc_id=existing.id,
                    )
            else:
                new_ioc = IOC(
                    organization_id=actor_org_id,
                    created_by_user_id=actor_user_id,
                    ioc_type=ioc_type,
                    raw_value=row.raw_value,
                    normalized_value=norm_val,
                    defanged_value=defang_val,
                    source_name=row.source_name or payload.source_name,
                    source_reference_url=row_ref,
                    status="new",
                    severity=row.severity or payload.default_severity,
                    confidence=(
                        row.confidence if row.confidence is not None else payload.default_confidence
                    ),
                    classification=row.classification or payload.default_classification,
                    epistemic_label=payload.default_epistemic_label,
                    tags=row_tags,
                    description=row.description,
                    first_seen_at=None,
                    last_seen_at=None,
                    sighting_count=1,
                )
                apply_classification_to_ioc(new_ioc)
                db.add(new_ioc)
                db.flush()
                ioc_map[key] = new_ioc
                created_count += 1
                item_rec = IOCImportItem(
                    organization_id=actor_org_id,
                    batch_id=batch.id,
                    row_number=row.row_number,
                    raw_value=row.raw_value,
                    detected_ioc_type=ioc_type,
                    normalized_value=norm_val,
                    defanged_value=defang_val,
                    item_status="created",
                    error_message=None,
                    ioc_id=new_ioc.id,
                )
        except Exception as exc:
            failed_count += 1
            safe_err = redact_sensitive(f"{type(exc).__name__}: {exc}")
            item_rec = IOCImportItem(
                organization_id=actor_org_id,
                batch_id=batch.id,
                row_number=row.row_number,
                raw_value=row.raw_value,
                detected_ioc_type=ioc_type,
                normalized_value=norm_val,
                defanged_value=defang_val,
                item_status="failed",
                error_message=str(safe_err)[:500],
                ioc_id=None,
            )

        db.add(item_rec)
        persisted_items.append(item_rec)

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))

    has_issues = (invalid_count + failed_count) > 0
    if failed_count == len(parsed_rows):
        batch_status = "failed"
    elif has_issues:
        batch_status = "completed_with_errors"
    else:
        batch_status = "completed"

    batch.status = batch_status
    batch.created_count = created_count
    batch.merged_count = merged_count
    batch.duplicate_count = duplicate_count
    batch.invalid_count = invalid_count
    batch.failed_count = failed_count
    batch.pending_count = 0
    batch.duration_ms = duration_ms
    batch.finished_at = finished_at

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="ioc_import.batch_completed",
        target_type="ioc_import_batch",
        target_id=str(batch.id),
        details={
            "input_format": batch.input_format,
            "on_duplicate": batch.on_duplicate,
            "status": batch.status,
            "total_rows": batch.total_rows,
            "created_count": created_count,
            "merged_count": merged_count,
            "duplicate_count": duplicate_count,
            "invalid_count": invalid_count,
            "failed_count": failed_count,
        },
    )
    db.commit()
    db.refresh(batch)
    return batch, persisted_items


def render_batch_items_csv(items: list[IOCImportItem]) -> str:
    """Export per-row batch results safely with defanged values & formula neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "row_number",
            "item_status",
            "detected_ioc_type",
            "defanged_or_raw_value",
            "error_message",
            "ioc_id",
        ]
    )
    for item in items:
        display_val = item.defanged_value or item.raw_value
        writer.writerow(
            [
                neutralize_csv_cell(item.row_number),
                neutralize_csv_cell(item.item_status),
                neutralize_csv_cell(item.detected_ioc_type or ""),
                neutralize_csv_cell(display_val),
                neutralize_csv_cell(item.error_message or ""),
                neutralize_csv_cell(str(item.ioc_id) if item.ioc_id else ""),
            ]
        )
    return buf.getvalue()
