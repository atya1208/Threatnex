from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import CertInAdvisory, IntelligenceItem, IntelligenceSource
from app.modules.certin.parser import parse_certin_item
from app.modules.users.audit import record_audit_event


def sync_certin_from_ingested_items(
    db: Session,
    *,
    actor_user_id: UUID,
    actor_org_id: UUID,
    is_admin: bool,
) -> tuple[int, int, int]:
    """Offline-safe idempotent extraction of CERT-In advisories from M12 intelligence_items."""
    source_scope = (
        or_(
            IntelligenceSource.organization_id.is_(None),
            IntelligenceSource.organization_id == actor_org_id,
        )
        if is_admin
        else IntelligenceSource.organization_id == actor_org_id
    )

    certin_items = list(
        db.execute(
            select(IntelligenceItem)
            .join(IntelligenceSource, IntelligenceItem.source_id == IntelligenceSource.id)
            .where(
                source_scope,
                or_(
                    IntelligenceSource.category == "cert_advisory",
                    func.lower(IntelligenceSource.name).like("%cert-in%"),
                    func.lower(IntelligenceItem.source_name_snapshot).like("%cert-in%"),
                    func.upper(IntelligenceItem.title).like("%CIVN-%"),
                    func.upper(IntelligenceItem.title).like("%CIAD-%"),
                ),
            )
            .order_by(IntelligenceItem.collected_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )

    scanned = len(certin_items)
    created = 0
    skipped = 0

    for item in certin_items:
        # Respect hybrid scope: non-admins cannot create shared advisories
        target_org_id = item.organization_id
        if target_org_id is None and not is_admin:
            skipped += 1
            continue

        parsed = parse_certin_item(
            title=item.title,
            summary=item.summary,
            canonical_url=item.canonical_url,
            external_id=item.external_id,
        )

        dup_filter = (
            (
                CertInAdvisory.organization_id.is_(None),
                func.upper(CertInAdvisory.advisory_id) == parsed.advisory_id.upper(),
            )
            if target_org_id is None
            else (
                CertInAdvisory.organization_id == target_org_id,
                func.upper(CertInAdvisory.advisory_id) == parsed.advisory_id.upper(),
            )
        )
        existing = db.execute(select(CertInAdvisory.id).where(*dup_filter)).scalar_one_or_none()
        if existing is not None:
            skipped += 1
            continue

        advisory = CertInAdvisory(
            organization_id=target_org_id,
            source_id=item.source_id,
            intelligence_item_id=item.id,
            advisory_id=parsed.advisory_id,
            advisory_type=parsed.advisory_type,
            severity=parsed.severity,
            title=parsed.title,
            summary=parsed.summary,
            affected_software=parsed.affected_software,
            cve_ids=parsed.cve_ids,
            original_url=item.canonical_url,
            published_at=item.published_at,
            collected_at=item.collected_at or datetime.now(UTC),
            epistemic_label="source_claim",
            triage_status="new",
            created_by_user_id=actor_user_id,
        )
        try:
            with db.begin_nested():
                db.add(advisory)
                db.flush()
            created += 1
        except IntegrityError:
            skipped += 1
            continue

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="certin.sync_completed",
        target_type="certin_advisory",
        target_id=None,
        details={
            "scanned_items": scanned,
            "created": created,
            "skipped_existing": skipped,
        },
    )
    db.commit()
    return scanned, created, skipped
