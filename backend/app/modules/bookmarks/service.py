from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import CertInAdvisory, IntelligenceBookmark, IntelligenceItem
from app.modules.bookmarks.schemas import BookmarkCreateRequest, BookmarkUpdateRequest
from app.modules.users.audit import record_audit_event


def create_bookmark(
    db: Session,
    *,
    payload: BookmarkCreateRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> IntelligenceBookmark:
    intel_item_id: UUID | None = None
    certin_advisory_id: UUID | None = None
    title_snapshot: str
    source_name_snapshot: str
    original_url_snapshot: str
    published_at_snapshot: datetime | None
    collected_at_snapshot: datetime

    if payload.record_type == "intel_item":
        item = db.execute(
            select(IntelligenceItem).where(
                IntelligenceItem.id == payload.record_id,
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == actor_org_id,
                ),
            )
        ).scalar_one_or_none()
        if item is None:
            raise HTTPException(status_code=404, detail="Intelligence item not found.")

        dup = db.execute(
            select(IntelligenceBookmark).where(
                IntelligenceBookmark.organization_id == actor_org_id,
                IntelligenceBookmark.intel_item_id == item.id,
            )
        ).scalar_one_or_none()
        if dup is not None:
            raise HTTPException(
                status_code=409,
                detail="This intelligence item is already bookmarked by your organization.",
            )

        intel_item_id = item.id
        title_snapshot = item.title
        source_name_snapshot = item.source_name_snapshot
        original_url_snapshot = item.canonical_url
        published_at_snapshot = item.published_at
        collected_at_snapshot = item.collected_at
    else:
        adv = db.execute(
            select(CertInAdvisory).where(
                CertInAdvisory.id == payload.record_id,
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == actor_org_id,
                ),
            )
        ).scalar_one_or_none()
        if adv is None:
            raise HTTPException(status_code=404, detail="CERT-In advisory not found.")

        dup = db.execute(
            select(IntelligenceBookmark).where(
                IntelligenceBookmark.organization_id == actor_org_id,
                IntelligenceBookmark.certin_advisory_id == adv.id,
            )
        ).scalar_one_or_none()
        if dup is not None:
            raise HTTPException(
                status_code=409,
                detail="This CERT-In advisory is already bookmarked by your organization.",
            )

        certin_advisory_id = adv.id
        title_snapshot = adv.title
        source_name_snapshot = f"CERT-In ({adv.advisory_id})"
        original_url_snapshot = adv.original_url
        published_at_snapshot = adv.published_at
        collected_at_snapshot = adv.collected_at

    bookmark = IntelligenceBookmark(
        organization_id=actor_org_id,
        created_by_user_id=actor_user_id,
        record_type=payload.record_type,
        intel_item_id=intel_item_id,
        certin_advisory_id=certin_advisory_id,
        title_snapshot=title_snapshot,
        source_name_snapshot=source_name_snapshot,
        original_url_snapshot=original_url_snapshot,
        published_at_snapshot=published_at_snapshot,
        collected_at_snapshot=collected_at_snapshot,
        tags=payload.tags,
        classification=payload.classification,
        priority=payload.priority,
        folder=payload.folder,
        annotation=payload.annotation,
        epistemic_label=payload.epistemic_label,
        is_archived=False,
        archived_at=None,
    )
    db.add(bookmark)
    db.flush()

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="bookmark.created",
        target_type="intelligence_bookmark",
        target_id=str(bookmark.id),
        details={
            "record_type": bookmark.record_type,
            "classification": bookmark.classification,
            "priority": bookmark.priority,
            "folder": bookmark.folder,
            "tag_count": len(bookmark.tags or []),
        },
    )
    db.commit()
    db.refresh(bookmark)
    return bookmark


def update_bookmark(
    db: Session,
    *,
    bookmark: IntelligenceBookmark,
    payload: BookmarkUpdateRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> IntelligenceBookmark:
    """Update curation/archive fields without ever mutating provenance snapshots."""
    action = "bookmark.updated"
    if payload.tags is not None:
        bookmark.tags = payload.tags
    if payload.classification is not None:
        bookmark.classification = payload.classification
    if payload.priority is not None:
        bookmark.priority = payload.priority
    if payload.folder is not None:
        bookmark.folder = payload.folder
    if "annotation" in payload.model_fields_set:
        bookmark.annotation = payload.annotation
    if payload.epistemic_label is not None:
        bookmark.epistemic_label = payload.epistemic_label

    if payload.is_archived is not None and payload.is_archived != bookmark.is_archived:
        bookmark.is_archived = payload.is_archived
        if payload.is_archived:
            bookmark.archived_at = datetime.now(UTC)
            action = "bookmark.archived"
        else:
            bookmark.archived_at = None
            action = "bookmark.restored"

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type="intelligence_bookmark",
        target_id=str(bookmark.id),
        details={
            "classification": bookmark.classification,
            "priority": bookmark.priority,
            "folder": bookmark.folder,
            "is_archived": bookmark.is_archived,
        },
    )
    db.commit()
    db.refresh(bookmark)
    return bookmark


def compute_facets(all_org_rows: list[IntelligenceBookmark]) -> dict[str, object]:
    total_active = 0
    total_archived = 0
    by_classification: Counter[str] = Counter()
    by_folder: Counter[str] = Counter()
    tag_counter: Counter[str] = Counter()

    for row in all_org_rows:
        if row.is_archived:
            total_archived += 1
        else:
            total_active += 1
        by_classification[row.classification] += 1
        by_folder[row.folder] += 1
        for tag in row.tags or []:
            tag_counter[str(tag).lower()] += 1

    return {
        "total_active": total_active,
        "total_archived": total_archived,
        "by_classification": dict(sorted(by_classification.items())),
        "by_folder": dict(sorted(by_folder.items())),
        "top_tags": dict(tag_counter.most_common(12)),
    }
