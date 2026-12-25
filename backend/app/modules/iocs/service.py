from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC
from app.modules.bookmarks.schemas import normalize_tags
from app.modules.ioc_classification.service import apply_classification_to_ioc
from app.modules.iocs.schemas import IOCCreateRequest, IOCUpdateRequest
from app.modules.iocs.validator import (
    IOCValidationError,
    neutralize_csv_cell,
    validate_and_normalize_ioc,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.users.audit import record_audit_event


def _validate_optional_ref_url(raw_url: str | None) -> str | None:
    if raw_url is None:
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    try:
        validated = validate_outbound_url(cleaned, resolve_dns=False)
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"source_reference_url rejected by SSRF guard: {exc}",
        ) from None
    return validated.url


def create_or_merge_ioc(
    db: Session,
    *,
    payload: IOCCreateRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> tuple[IOC, bool]:
    """Create a single IOC or merge sighting; returns (ioc, created_new)."""
    try:
        norm = validate_and_normalize_ioc(payload.ioc_type, payload.value)
    except IOCValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    safe_ref_url = _validate_optional_ref_url(payload.source_reference_url)

    existing = db.execute(
        select(IOC).where(
            IOC.organization_id == actor_org_id,
            IOC.ioc_type == norm.ioc_type,
            IOC.normalized_value == norm.normalized_value,
        )
    ).scalar_one_or_none()

    if existing is not None:
        if payload.on_duplicate == "reject":
            raise HTTPException(
                status_code=409,
                detail=f"Duplicate IOC already exists (ioc_id={existing.id}).",
            )
        existing.sighting_count = int(existing.sighting_count) + 1
        existing.last_seen_at = payload.last_seen_at or datetime.now(UTC)
        existing.tags = normalize_tags([*(existing.tags or []), *payload.tags])
        record_audit_event(
            db,
            organization_id=actor_org_id,
            actor_user_id=actor_user_id,
            action="ioc.sighting_merged",
            target_type="ioc",
            target_id=str(existing.id),
            details={
                "ioc_type": existing.ioc_type,
                "sighting_count": existing.sighting_count,
            },
        )
        db.commit()
        db.refresh(existing)
        return existing, False

    ioc = IOC(
        organization_id=actor_org_id,
        created_by_user_id=actor_user_id,
        ioc_type=norm.ioc_type,
        raw_value=norm.raw_value,
        normalized_value=norm.normalized_value,
        defanged_value=norm.defanged_value,
        source_name=payload.source_name,
        source_reference_url=safe_ref_url,
        intelligence_item_id=payload.intelligence_item_id,
        certin_advisory_id=payload.certin_advisory_id,
        status=payload.status,
        severity=payload.severity,
        confidence=payload.confidence,
        classification=payload.classification,
        epistemic_label=payload.epistemic_label,
        tags=payload.tags,
        description=payload.description,
        first_seen_at=payload.first_seen_at,
        last_seen_at=payload.last_seen_at,
        sighting_count=1,
    )
    apply_classification_to_ioc(ioc)
    db.add(ioc)
    db.flush()

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="ioc.created",
        target_type="ioc",
        target_id=str(ioc.id),
        details={
            "ioc_type": ioc.ioc_type,
            "severity": ioc.severity,
            "classification": ioc.classification,
        },
    )
    db.commit()
    db.refresh(ioc)
    return ioc, True


def update_ioc(
    db: Session,
    *,
    ioc: IOC,
    payload: IOCUpdateRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> IOC:
    """Update analyst triage fields while keeping indicator values strictly immutable."""
    if payload.status is not None:
        ioc.status = payload.status
    if payload.severity is not None:
        ioc.severity = payload.severity
    if payload.confidence is not None:
        ioc.confidence = payload.confidence
    if payload.classification is not None:
        ioc.classification = payload.classification
    if payload.epistemic_label is not None:
        ioc.epistemic_label = payload.epistemic_label
    if payload.tags is not None:
        ioc.tags = payload.tags
    if "description" in payload.model_fields_set:
        ioc.description = payload.description
    if "first_seen_at" in payload.model_fields_set:
        ioc.first_seen_at = payload.first_seen_at
    if "last_seen_at" in payload.model_fields_set:
        ioc.last_seen_at = payload.last_seen_at
    if "source_reference_url" in payload.model_fields_set:
        ioc.source_reference_url = _validate_optional_ref_url(payload.source_reference_url)

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="ioc.updated",
        target_type="ioc",
        target_id=str(ioc.id),
        details={
            "ioc_type": ioc.ioc_type,
            "status": ioc.status,
            "severity": ioc.severity,
            "confidence": ioc.confidence,
        },
    )
    db.commit()
    db.refresh(ioc)
    return ioc


def compute_ioc_facets(rows: list[IOC]) -> dict[str, dict[str, int]]:
    by_type: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    for row in rows:
        by_type[row.ioc_type] += 1
        by_status[row.status] += 1
        by_severity[row.severity] += 1
    return {
        "by_type": dict(sorted(by_type.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_severity": dict(sorted(by_severity.items())),
    }


def render_iocs_csv(rows: list[IOC], *, defang: bool = True) -> str:
    """Export IOCs to CSV (defanged by default) with formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "ioc_type",
            "defanged_value" if defang else "value",
            "status",
            "severity",
            "confidence",
            "classification",
            "epistemic_label",
            "source_name",
            "sighting_count",
            "tags",
            "first_seen_at",
            "last_seen_at",
            "description",
        ]
    )
    for row in rows:
        export_val = row.defanged_value if defang else row.normalized_value
        writer.writerow(
            [
                neutralize_csv_cell(str(row.id)),
                neutralize_csv_cell(row.ioc_type),
                neutralize_csv_cell(export_val),
                neutralize_csv_cell(row.status),
                neutralize_csv_cell(row.severity),
                neutralize_csv_cell(row.confidence),
                neutralize_csv_cell(row.classification),
                neutralize_csv_cell(row.epistemic_label),
                neutralize_csv_cell(row.source_name),
                neutralize_csv_cell(row.sighting_count),
                neutralize_csv_cell(",".join(row.tags or [])),
                neutralize_csv_cell(row.first_seen_at.isoformat() if row.first_seen_at else ""),
                neutralize_csv_cell(row.last_seen_at.isoformat() if row.last_seen_at else ""),
                neutralize_csv_cell(row.description or ""),
            ]
        )
    return buf.getvalue()


def render_iocs_json(rows: list[IOC], *, defang: bool = True) -> str:
    """Export IOCs to structured JSON (defanged by default)."""
    payload = [
        {
            "id": str(row.id),
            "ioc_type": row.ioc_type,
            "value": row.defanged_value if defang else row.normalized_value,
            "defanged": defang,
            "status": row.status,
            "severity": row.severity,
            "confidence": int(row.confidence),
            "classification": row.classification,
            "epistemic_label": row.epistemic_label,
            "source_name": row.source_name,
            "sighting_count": int(row.sighting_count),
            "tags": list(row.tags or []),
            "first_seen_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
            "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
            "description": row.description,
        }
        for row in rows
    ]
    return json.dumps(payload, indent=2)


def render_iocs_txt(rows: list[IOC], *, defang: bool = True) -> str:
    """Export one IOC per line as plain text (defanged by default)."""
    return "\n".join(row.defanged_value if defang else row.normalized_value for row in rows)
