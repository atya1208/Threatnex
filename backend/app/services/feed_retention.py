from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import and_, delete, exists, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import (
    IOC,
    CampaignLink,
    CertInAdvisory,
    FeedFetchRun,
    HuntNode,
    IntelligenceBookmark,
    IntelligenceItem,
    MalwareReference,
    MitreMapping,
    ReportEvidenceLink,
    ThreatActorEvidence,
    VulnerabilityLink,
    WatchlistHit,
)


def _prunable_item_conditions(org_id: UUID, cutoff: datetime) -> list[Any]:
    return [
        IntelligenceItem.organization_id == org_id,
        IntelligenceItem.collected_at < cutoff,
        ~exists(
            select(IntelligenceBookmark.id).where(
                IntelligenceBookmark.intel_item_id == IntelligenceItem.id
            )
        ),
        ~exists(
            select(WatchlistHit.id).where(
                and_(
                    WatchlistHit.organization_id == org_id,
                    WatchlistHit.source_type == "intel_item",
                    WatchlistHit.source_id == IntelligenceItem.id,
                )
            )
        ),
        ~exists(
            select(ReportEvidenceLink.id).where(
                ReportEvidenceLink.intelligence_item_id == IntelligenceItem.id
            )
        ),
        ~exists(
            select(HuntNode.id).where(HuntNode.intelligence_item_id == IntelligenceItem.id)
        ),
        ~exists(
            select(MitreMapping.id).where(MitreMapping.intelligence_item_id == IntelligenceItem.id)
        ),
        ~exists(
            select(ThreatActorEvidence.id).where(
                ThreatActorEvidence.intelligence_item_id == IntelligenceItem.id
            )
        ),
        ~exists(
            select(MalwareReference.id).where(
                MalwareReference.intelligence_item_id == IntelligenceItem.id
            )
        ),
        ~exists(
            select(CampaignLink.id).where(CampaignLink.intelligence_item_id == IntelligenceItem.id)
        ),
        ~exists(
            select(VulnerabilityLink.id).where(
                VulnerabilityLink.intelligence_item_id == IntelligenceItem.id
            )
        ),
        ~exists(
            select(CertInAdvisory.id).where(
                CertInAdvisory.intelligence_item_id == IntelligenceItem.id
            )
        ),
        ~exists(select(IOC.id).where(IOC.intelligence_item_id == IntelligenceItem.id)),
    ]


def _prunable_ioc_conditions(org_id: UUID, cutoff: datetime) -> list[Any]:
    return [
        IOC.organization_id == org_id,
        IOC.created_at < cutoff,
        ~exists(
            select(WatchlistHit.id).where(
                and_(
                    WatchlistHit.organization_id == org_id,
                    WatchlistHit.source_type == "ioc",
                    WatchlistHit.source_id == IOC.id,
                )
            )
        ),
        ~exists(select(ReportEvidenceLink.id).where(ReportEvidenceLink.ioc_id == IOC.id)),
        ~exists(select(HuntNode.id).where(HuntNode.ioc_id == IOC.id)),
        ~exists(select(MitreMapping.id).where(MitreMapping.ioc_id == IOC.id)),
        ~exists(select(ThreatActorEvidence.id).where(ThreatActorEvidence.ioc_id == IOC.id)),
        ~exists(select(MalwareReference.id).where(MalwareReference.ioc_id == IOC.id)),
        ~exists(select(CampaignLink.id).where(CampaignLink.ioc_id == IOC.id)),
        ~exists(select(VulnerabilityLink.id).where(VulnerabilityLink.ioc_id == IOC.id)),
    ]


def _prunable_run_conditions(org_id: UUID, cutoff: datetime) -> list[Any]:
    return [
        FeedFetchRun.organization_id == org_id,
        FeedFetchRun.started_at < cutoff,
    ]


def _chunked_delete(
    db: Session,
    model: type[Any],
    conditions: list[Any],
    batch_size: int,
) -> int:
    deleted_total = 0
    while True:
        batch_ids = list(
            db.execute(select(model.id).where(*conditions).limit(batch_size)).scalars().all()
        )
        if not batch_ids:
            break
        result = db.execute(delete(model).where(model.id.in_(batch_ids)))
        deleted_total += int(result.rowcount or len(batch_ids))
    return deleted_total


def prune_feed_data(
    db: Session,
    *,
    organization_id: UUID,
    settings: Settings | None = None,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Prune unreferenced expired feed items, stale IOCs, and old fetch runs.

    Respects tenant isolation (`organization_id` scoping + caller-bound FORCE RLS context).
    Returns `{items_pruned, iocs_pruned, runs_pruned, dry_run}`.
    """
    cfg = settings or Settings()
    if not cfg.feed_retention_enabled or cfg.feed_retention_days <= 0:
        return {
            "items_pruned": 0,
            "iocs_pruned": 0,
            "runs_pruned": 0,
            "dry_run": dry_run,
        }

    cutoff = (now or datetime.now(UTC)) - timedelta(days=cfg.feed_retention_days)
    batch_size = max(1, int(cfg.feed_retention_batch_size))

    # Delete unreferenced stale IOCs first so IOCs referencing an old item are already handled.
    ioc_conds = _prunable_ioc_conditions(organization_id, cutoff)
    item_conds = _prunable_item_conditions(organization_id, cutoff)
    run_conds = _prunable_run_conditions(organization_id, cutoff)

    if dry_run:
        iocs_count = int(db.execute(select(func.count(IOC.id)).where(*ioc_conds)).scalar_one() or 0)
        items_count = int(
            db.execute(select(func.count(IntelligenceItem.id)).where(*item_conds)).scalar_one() or 0
        )
        runs_count = int(
            db.execute(select(func.count(FeedFetchRun.id)).where(*run_conds)).scalar_one() or 0
        )
        return {
            "items_pruned": items_count,
            "iocs_pruned": iocs_count,
            "runs_pruned": runs_count,
            "dry_run": True,
        }

    iocs_pruned = _chunked_delete(db, IOC, ioc_conds, batch_size)
    db.flush()
    items_pruned = _chunked_delete(db, IntelligenceItem, item_conds, batch_size)
    runs_pruned = _chunked_delete(db, FeedFetchRun, run_conds, batch_size)
    db.commit()

    return {
        "items_pruned": items_pruned,
        "iocs_pruned": iocs_pruned,
        "runs_pruned": runs_pruned,
        "dry_run": False,
    }
