from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    HuntCase,
    HuntEvidence,
    IntelligenceBookmark,
    ReportEvidenceLink,
    RetentionPolicy,
)
from app.modules.users.audit import record_audit_event

DEFAULT_POLICIES: tuple[tuple[str, int], ...] = (
    ("transient_noise", 48),
    ("enrichment_cache", 168),
    ("intelligence_items", 720),
    ("bookmarks", 2160),
    ("hunt_evidence", 8760),
)


def list_or_default_policies(db: Session, org_id: UUID) -> list[dict[str, object]]:
    existing = list(
        db.execute(select(RetentionPolicy).where(RetentionPolicy.organization_id == org_id))
        .scalars()
        .all()
    )
    by_class = {p.data_class: p for p in existing}
    out: list[dict[str, object]] = []
    for data_class, default_hours in DEFAULT_POLICIES:
        row = by_class.get(data_class)
        if row is not None:
            out.append(
                {
                    "data_class": row.data_class,
                    "retention_hours": int(row.retention_hours),
                    "auto_cleanup_enabled": bool(row.auto_cleanup_enabled),
                    "protect_case_evidence": bool(row.protect_case_evidence),
                    "protect_report_linked": bool(row.protect_report_linked),
                    "is_default": False,
                }
            )
        else:
            out.append(
                {
                    "data_class": data_class,
                    "retention_hours": default_hours,
                    "auto_cleanup_enabled": False,
                    "protect_case_evidence": True,
                    "protect_report_linked": True,
                    "is_default": True,
                }
            )
    return out


def upsert_policy(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    data_class: str,
    retention_hours: int,
    auto_cleanup_enabled: bool,
    protect_case_evidence: bool,
    protect_report_linked: bool,
) -> RetentionPolicy:
    row = db.execute(
        select(RetentionPolicy)
        .where(RetentionPolicy.organization_id == org_id)
        .where(RetentionPolicy.data_class == data_class)
    ).scalar_one_or_none()
    if row is None:
        row = RetentionPolicy(
            organization_id=org_id,
            data_class=data_class,
            retention_hours=retention_hours,
            auto_cleanup_enabled=auto_cleanup_enabled,
            protect_case_evidence=protect_case_evidence,
            protect_report_linked=protect_report_linked,
            updated_by_user_id=actor_user_id,
        )
        db.add(row)
    else:
        row.retention_hours = retention_hours
        row.auto_cleanup_enabled = auto_cleanup_enabled
        row.protect_case_evidence = protect_case_evidence
        row.protect_report_linked = protect_report_linked
        row.updated_by_user_id = actor_user_id

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="retention.policy_updated",
        target_type="retention_policy",
        target_id=data_class,
        details={
            "data_class": data_class,
            "retention_hours": retention_hours,
            "auto_cleanup_enabled": auto_cleanup_enabled,
        },
    )
    db.commit()
    return row


def run_retention_dry_run(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
) -> dict[str, object]:
    """Evaluate expired records WITHOUT deleting anything; always protect holds & refs."""
    now = datetime.now(UTC)
    bookmarks = list(
        db.execute(
            select(IntelligenceBookmark).where(IntelligenceBookmark.organization_id == org_id)
        )
        .scalars()
        .all()
    )
    report_links = list(
        db.execute(select(ReportEvidenceLink).where(ReportEvidenceLink.organization_id == org_id))
        .scalars()
        .all()
    )
    cases = list(
        db.execute(select(HuntCase).where(HuntCase.organization_id == org_id)).scalars().all()
    )
    evidence = list(
        db.execute(select(HuntEvidence).where(HuntEvidence.organization_id == org_id))
        .scalars()
        .all()
    )

    linked_intel_ids = {r.intelligence_item_id for r in report_links if r.intelligence_item_id}
    linked_certin_ids = {r.certin_advisory_id for r in report_links if r.certin_advisory_id}

    eligible_bookmarks = 0
    protected_skipped = 0
    for bm in bookmarks:
        if bm.expires_at is None or bm.expires_at > now:
            continue
        is_report_ref = (bm.intel_item_id is not None and bm.intel_item_id in linked_intel_ids) or (
            bm.certin_advisory_id is not None and bm.certin_advisory_id in linked_certin_ids
        )
        if bm.is_preserved or is_report_ref:
            protected_skipped += 1
        else:
            eligible_bookmarks += 1

    preserved_cases = sum(1 for c in cases if c.is_preserved)
    preserved_evidence = sum(1 for e in evidence if e.is_preserved)
    protected_skipped += preserved_cases + preserved_evidence

    result = {
        "dry_run": True,
        "deleted_count": 0,
        "eligible_bookmarks": eligible_bookmarks,
        "protected_skipped": protected_skipped,
        "preserved_cases": preserved_cases,
        "preserved_evidence": preserved_evidence,
        "evaluated_at_utc": now.isoformat().replace("+00:00", "Z"),
    }
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="retention.cleanup_dry_run",
        target_type="retention_policy",
        target_id=None,
        details=result,
    )
    db.commit()
    return result
