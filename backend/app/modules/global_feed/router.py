from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import IntelligenceItem, IntelligenceSource, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.global_feed.classifier import classify_intel_item
from app.modules.global_feed.freshness import compute_source_freshness, is_international_source
from app.modules.global_feed.schemas import (
    ClassifyBackfillResponse,
    GlobalFacetCounts,
    GlobalFeedItemResponse,
    GlobalFeedListResponse,
    GlobalFetchBatchResponse,
    GlobalFreshnessSummary,
    GlobalScope,
    GlobalTriageStatus,
    ItemCategory,
    SeverityHint,
    ThreatType,
    UpdateGlobalItemTriageRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, Role, require_permission

router = APIRouter(prefix="/global-feed", tags=["Global Intelligence Feed"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_item_response(item: IntelligenceItem, reliability_tier: str) -> GlobalFeedItemResponse:
    return GlobalFeedItemResponse(
        id=str(item.id),
        organization_id=str(item.organization_id) if item.organization_id else None,
        scope="shared" if item.organization_id is None else "org",
        source_id=str(item.source_id),
        source_name_snapshot=item.source_name_snapshot,
        reliability_tier=reliability_tier,
        external_id=item.external_id,
        canonical_url=item.canonical_url,
        title=item.title,
        summary=item.summary,
        raw_categories=list(item.raw_categories or []),
        region=item.region,
        category=item.category,  # type: ignore[arg-type]
        threat_type=item.threat_type,  # type: ignore[arg-type]
        severity_hint=item.severity_hint,  # type: ignore[arg-type]
        cve_ids=list(item.cve_ids or []),
        triage_status=item.triage_status,  # type: ignore[arg-type]
        published_at=item.published_at.isoformat() if item.published_at else None,
        collected_at=item.collected_at.isoformat(),
        content_hash=item.content_hash,
        epistemic_label=item.epistemic_label,
    )


@router.get("/items", response_model=GlobalFeedListResponse)
def list_global_feed_items(
    scope: GlobalScope = Query(default="international"),  # noqa: B008
    region: str | None = Query(default=None, max_length=64),  # noqa: B008
    category: ItemCategory | None = Query(default=None),  # noqa: B008
    threat_type: ThreatType | None = Query(default=None),  # noqa: B008
    severity_hint: SeverityHint | None = Query(default=None),  # noqa: B008
    triage_status: GlobalTriageStatus | None = Query(default=None),  # noqa: B008
    source_id: UUID | None = Query(default=None),  # noqa: B008
    cve_id: str | None = Query(default=None, max_length=32),  # noqa: B008
    search: str | None = Query(default=None, max_length=120),  # noqa: B008
    date_from: datetime | None = Query(default=None),  # noqa: B008
    date_to: datetime | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> GlobalFeedListResponse:
    if date_from is not None and date_to is not None and date_from > date_to:
        raise HTTPException(status_code=400, detail="date_from must not be later than date_to.")

    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    base_scope = or_(
        IntelligenceItem.organization_id.is_(None),
        IntelligenceItem.organization_id == user.organization_id,
    )
    conditions = [base_scope]
    if scope == "international" and category is None:
        conditions.append(IntelligenceItem.category != "cert_advisory")
    if region is not None and region.strip():
        conditions.append(func.lower(IntelligenceItem.region) == region.strip().lower())
    if category is not None:
        conditions.append(IntelligenceItem.category == category)
    if threat_type is not None:
        conditions.append(IntelligenceItem.threat_type == threat_type)
    if severity_hint is not None:
        conditions.append(IntelligenceItem.severity_hint == severity_hint)
    if triage_status is not None:
        conditions.append(IntelligenceItem.triage_status == triage_status)
    if source_id is not None:
        conditions.append(IntelligenceItem.source_id == source_id)
    if cve_id is not None and cve_id.strip():
        needle = f"%{cve_id.strip().upper()}%"
        conditions.append(func.upper(cast(IntelligenceItem.cve_ids, String)).like(needle))
    if search is not None and search.strip():
        pattern = f"%{search.strip().lower()}%"
        conditions.append(
            or_(
                func.lower(IntelligenceItem.title).like(pattern),
                func.lower(func.coalesce(IntelligenceItem.summary, "")).like(pattern),
                func.lower(IntelligenceItem.source_name_snapshot).like(pattern),
            )
        )
    if date_from is not None:
        conditions.append(IntelligenceItem.collected_at >= date_from)
    if date_to is not None:
        conditions.append(IntelligenceItem.collected_at <= date_to)

    total = int(
        db.execute(select(func.count(IntelligenceItem.id)).where(*conditions)).scalar_one() or 0
    )
    rows = db.execute(
        select(IntelligenceItem, IntelligenceSource.reliability_tier)
        .join(IntelligenceSource, IntelligenceItem.source_id == IntelligenceSource.id)
        .where(*conditions)
        .order_by(
            func.least(
                func.coalesce(
                    IntelligenceItem.published_at,
                    IntelligenceItem.collected_at,
                    IntelligenceItem.created_at,
                ),
                func.coalesce(
                    IntelligenceItem.collected_at,
                    IntelligenceItem.created_at,
                    func.now(),
                ),
            )
            .desc()
            .nulls_last(),
            IntelligenceItem.id.desc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()

    items = [_to_item_response(item, str(tier)) for item, tier in rows]

    # Compute facet counts over visible scope
    facet_scope = (
        (base_scope, IntelligenceItem.category != "cert_advisory")
        if scope == "international"
        else (base_scope,)
    )
    cat_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(IntelligenceItem.category, func.count(IntelligenceItem.id))
            .where(*facet_scope)
            .group_by(IntelligenceItem.category)
        ).all()
    }
    type_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(IntelligenceItem.threat_type, func.count(IntelligenceItem.id))
            .where(*facet_scope)
            .group_by(IntelligenceItem.threat_type)
        ).all()
    }
    sev_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(IntelligenceItem.severity_hint, func.count(IntelligenceItem.id))
            .where(*facet_scope)
            .group_by(IntelligenceItem.severity_hint)
        ).all()
    }
    reg_counts = {
        str(k): int(v)
        for k, v in db.execute(
            select(IntelligenceItem.region, func.count(IntelligenceItem.id))
            .where(*facet_scope)
            .group_by(IntelligenceItem.region)
        ).all()
    }

    # Freshness summary across visible international sources
    now = datetime.now(UTC)
    visible_sources = list(
        db.execute(
            select(IntelligenceSource).where(
                or_(
                    IntelligenceSource.organization_id.is_(None),
                    IntelligenceSource.organization_id == user.organization_id,
                )
            )
        )
        .scalars()
        .all()
    )
    fresh = {"healthy": 0, "stale": 0, "failing": 0, "rate_limited": 0, "never_fetched": 0}
    for src in visible_sources:
        if scope == "international" and not is_international_source(src):
            continue
        state = compute_source_freshness(src, now=now)
        fresh[state] = fresh.get(state, 0) + 1

    return GlobalFeedListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        facets=GlobalFacetCounts(
            categories=cat_counts,
            threat_types=type_counts,
            severities=sev_counts,
            regions=reg_counts,
        ),
        freshness=GlobalFreshnessSummary(**fresh),
    )


@router.get("/items/{item_id}", response_model=GlobalFeedItemResponse)
def get_global_feed_item(
    item_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> GlobalFeedItemResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IntelligenceItem, IntelligenceSource.reliability_tier)
        .join(IntelligenceSource, IntelligenceItem.source_id == IntelligenceSource.id)
        .where(
            IntelligenceItem.id == item_id,
            or_(
                IntelligenceItem.organization_id.is_(None),
                IntelligenceItem.organization_id == user.organization_id,
            ),
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Intelligence item not found.")
    item, tier = row
    return _to_item_response(item, str(tier))


@router.patch("/items/{item_id}/triage", response_model=GlobalFeedItemResponse)
def triage_global_feed_item(
    item_id: UUID,
    payload: UpdateGlobalItemTriageRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> GlobalFeedItemResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    row = db.execute(
        select(IntelligenceItem, IntelligenceSource.reliability_tier)
        .join(IntelligenceSource, IntelligenceItem.source_id == IntelligenceSource.id)
        .where(
            IntelligenceItem.id == item_id,
            or_(
                IntelligenceItem.organization_id.is_(None),
                IntelligenceItem.organization_id == user.organization_id,
            ),
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Intelligence item not found.")
    item, tier = row
    if item.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to triage shared intelligence items.",
        )

    old_status = item.triage_status
    item.triage_status = payload.triage_status
    if old_status != payload.triage_status:
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="global_feed.item_triaged",
            target_type="intelligence_item",
            target_id=str(item.id),
            details={"from": old_status, "to": payload.triage_status},
        )
    db.commit()
    db.refresh(item)
    return _to_item_response(item, str(tier))


@router.post("/classify", response_model=ClassifyBackfillResponse)
def classify_existing_items(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ClassifyBackfillResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    scope_filter = (
        or_(
            IntelligenceItem.organization_id.is_(None),
            IntelligenceItem.organization_id == user.organization_id,
        )
        if user.role == Role.ADMIN.value
        else IntelligenceItem.organization_id == user.organization_id
    )
    rows = db.execute(
        select(IntelligenceItem, IntelligenceSource)
        .join(IntelligenceSource, IntelligenceItem.source_id == IntelligenceSource.id)
        .where(scope_filter)
        .limit(500)
    ).all()

    scanned = len(rows)
    updated = 0
    for item, src in rows:
        classified = classify_intel_item(
            title=item.title,
            summary=item.summary,
            raw_categories=list(item.raw_categories or []),
        )
        changed = False
        if item.region != src.region:
            item.region = src.region
            changed = True
        if item.category != src.category:
            item.category = src.category
            changed = True
        if item.threat_type != classified.threat_type:
            item.threat_type = classified.threat_type
            changed = True
        if item.severity_hint != classified.severity_hint:
            item.severity_hint = classified.severity_hint
            changed = True
        if list(item.cve_ids or []) != classified.cve_ids:
            item.cve_ids = classified.cve_ids
            changed = True
        if changed:
            updated += 1

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="global_feed.classify_completed",
        target_type="intelligence_item",
        target_id=None,
        details={"scanned": scanned, "updated": updated},
    )
    db.commit()
    return ClassifyBackfillResponse(scanned=scanned, updated=updated)


@router.post("/fetch", response_model=GlobalFetchBatchResponse)
def fetch_international_feeds(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> GlobalFetchBatchResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    scope_filter = (
        or_(
            IntelligenceSource.organization_id.is_(None),
            IntelligenceSource.organization_id == user.organization_id,
        )
        if user.role == Role.ADMIN.value
        else IntelligenceSource.organization_id == user.organization_id
    )
    sources = [
        src
        for src in db.execute(
            select(IntelligenceSource)
            .where(
                scope_filter,
                IntelligenceSource.is_enabled.is_(True),
                IntelligenceSource.source_type != "manual",
            )
            .order_by(IntelligenceSource.name.asc())
            .limit(25)
        )
        .scalars()
        .all()
        if is_international_source(src)
    ]

    from app.modules.feeds.service import ingest_source

    succeeded = failed = rate_limited = ssrf_blocked = 0
    for src in sources:
        _bind_context(db, user)
        run = ingest_source(
            db,
            src,
            actor_user_id=user.id,
            actor_org_id=user.organization_id,
        )
        if run.status == "ok":
            succeeded += 1
        elif run.status == "rate_limited":
            rate_limited += 1
        elif run.status == "ssrf_blocked":
            ssrf_blocked += 1
        else:
            failed += 1

    return GlobalFetchBatchResponse(
        sources_attempted=len(sources),
        succeeded=succeeded,
        failed=failed,
        rate_limited=rate_limited,
        ssrf_blocked=ssrf_blocked,
    )
