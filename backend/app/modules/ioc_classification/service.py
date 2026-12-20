from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC
from app.modules.ioc_classification.engine import classify_ioc
from app.modules.users.audit import record_audit_event


def apply_classification_to_ioc(ioc: IOC) -> None:
    """Classify one IOC ORM record in place strictly into derived classification columns."""
    res = classify_ioc(ioc.normalized_value, explicit_type=ioc.ioc_type)
    ioc.ioc_subtype = res.ioc_subtype
    ioc.network_scope = res.network_scope
    ioc.is_routable = res.is_routable
    ioc.validation_status = res.validation_status
    ioc.validation_warnings = res.warnings
    ioc.classification_metadata = res.metadata
    ioc.classified_at = datetime.now(UTC)


def reclassify_org_iocs(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    reclassify_all: bool = False,
) -> dict[str, int]:
    stmt = select(IOC).where(IOC.organization_id == actor_org_id)
    if not reclassify_all:
        stmt = stmt.where(IOC.classified_at.is_(None))
    rows = list(db.execute(stmt).scalars().all())

    updated = 0
    valid_count = 0
    warning_count = 0
    invalid_count = 0
    for row in rows:
        apply_classification_to_ioc(row)
        updated += 1
        if row.validation_status == "valid":
            valid_count += 1
        elif row.validation_status == "warning":
            warning_count += 1
        else:
            invalid_count += 1

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="ioc_classification.reclassify_completed",
        target_type="ioc",
        target_id=str(actor_org_id),
        details={
            "reclassify_all": reclassify_all,
            "scanned": len(rows),
            "updated": updated,
            "valid_count": valid_count,
            "warning_count": warning_count,
            "invalid_count": invalid_count,
        },
    )
    db.commit()
    return {
        "scanned": len(rows),
        "updated": updated,
        "valid_count": valid_count,
        "warning_count": warning_count,
        "invalid_count": invalid_count,
    }


def compute_classification_summary(rows: list[IOC]) -> dict[str, object]:
    by_status: Counter[str] = Counter()
    by_scope: Counter[str] = Counter()
    by_subtype: Counter[str] = Counter()
    warning_counts: Counter[str] = Counter()

    for row in rows:
        by_status[row.validation_status or "valid"] += 1
        by_scope[row.network_scope or "unknown"] += 1
        if row.ioc_subtype:
            by_subtype[row.ioc_subtype] += 1
        for w in row.validation_warnings or []:
            if isinstance(w, dict) and w.get("code"):
                warning_counts[str(w["code"])] += 1

    return {
        "total_iocs": len(rows),
        "by_validation_status": dict(sorted(by_status.items())),
        "by_network_scope": dict(sorted(by_scope.items())),
        "by_subtype": dict(sorted(by_subtype.items())),
        "top_warnings": dict(warning_counts.most_common(12)),
    }
