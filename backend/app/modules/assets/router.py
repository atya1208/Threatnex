from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import HuntCase, OrgAsset, User, UserSession, WatchlistHit
from app.db.rls import set_tenant_context
from app.modules.ai_assistant.assessment import ATTRIBUTION_CAVEAT
from app.modules.assets.matcher import (
    WatchlistEntry,
    match_candidates_against_watchlist,
    normalize_asset_value,
)
from app.modules.assets.schemas import (
    AssetCriticality,
    AssetMatchHit,
    AssetMatchRequest,
    AssetMatchResponse,
    AssetResponse,
    AssetType,
    CreateAssetRequest,
    CreateWatchlistHitRequest,
    GeoTier,
    HitTriageStatus,
    PromoteHitToHuntRequest,
    PromoteHitToHuntResponse,
    TriageQueueSummaryResponse,
    UpdateAssetRequest,
    UpdateWatchlistHitRequest,
    WatchlistHitResponse,
)
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.reports.briefing_export import render_defanged_watchlist_csv
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record, has_module_action
from app.modules.users.rbac import Permission, require_permission

SLA_TARGET_HOURS: dict[str, int] = {
    "P1_INDIA": 4,
    "P2_NEIGHBOURS": 12,
    "P3_GLOBAL": 24,
}

_GEO_TIER_ORDER: dict[str, int] = {
    "P1_INDIA": 0,
    "P2_NEIGHBOURS": 1,
    "P3_GLOBAL": 2,
}

_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"triaging", "escalated", "dismissed"}),
    "triaging": frozenset({"escalated", "dismissed", "new"}),
    "dismissed": frozenset({"new", "triaging"}),
    "escalated": frozenset(),
}

router = APIRouter(prefix="/assets", tags=["Asset & Crown-Jewel Watchlist"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(asset: OrgAsset) -> AssetResponse:
    return AssetResponse(
        id=str(asset.id),
        organization_id=str(asset.organization_id),
        asset_code=asset.asset_code,
        asset_type=asset.asset_type,  # type: ignore[arg-type]
        value=asset.value,
        normalized_value=asset.normalized_value,
        criticality=asset.criticality,  # type: ignore[arg-type]
        geo_tier=getattr(asset, "geo_tier", "P3_GLOBAL"),  # type: ignore[arg-type]
        owner_team=asset.owner_team,
        notes=asset.notes,
        is_active=asset.is_active,
        created_by_user_id=str(asset.created_by_user_id) if asset.created_by_user_id else None,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


def _compute_sla(hit: WatchlistHit, now: datetime | None = None) -> tuple[float, int, bool]:
    ref = now or datetime.now(UTC)
    created = hit.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    age_hours = max(0.0, round((ref - created).total_seconds() / 3600.0, 2))
    target = SLA_TARGET_HOURS.get(hit.geo_tier, 24)
    is_stale = hit.triage_status in ("new", "triaging") and age_hours > target
    return age_hours, target, is_stale


def _hit_to_response(hit: WatchlistHit, now: datetime | None = None) -> WatchlistHitResponse:
    age_hours, target, is_stale = _compute_sla(hit, now)
    return WatchlistHitResponse(
        id=str(hit.id),
        organization_id=str(hit.organization_id),
        asset_id=str(hit.asset_id),
        source_type=hit.source_type,  # type: ignore[arg-type]
        source_id=str(hit.source_id),
        matched_term=hit.matched_term,
        geo_tier=hit.geo_tier,  # type: ignore[arg-type]
        triage_status=hit.triage_status,  # type: ignore[arg-type]
        assigned_user_id=str(hit.assigned_user_id) if hit.assigned_user_id else None,
        linked_hunt_case_id=str(hit.linked_hunt_case_id) if hit.linked_hunt_case_id else None,
        dedup_hash=hit.dedup_hash,
        age_hours=age_hours,
        sla_target_hours=target,
        is_stale=is_stale,
        created_at=hit.created_at,
        updated_at=hit.updated_at,
    )


def compute_hit_dedup_hash(
    org_id: UUID, asset_id: UUID, source_type: str, source_id: UUID, matched_term: str
) -> str:
    raw = f"{org_id}:{asset_id}:{source_type}:{source_id}:{matched_term.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_watchlist_hit(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID | None,
    asset_id: UUID,
    source_type: str,
    source_id: UUID,
    matched_term: str,
    geo_tier: str = "P3_GLOBAL",
) -> tuple[WatchlistHit, bool]:
    """Idempotently persist a watchlist hit using (organization_id, dedup_hash)."""
    dedup = compute_hit_dedup_hash(org_id, asset_id, source_type, source_id, matched_term)
    existing = db.execute(
        select(WatchlistHit)
        .where(WatchlistHit.organization_id == org_id)
        .where(WatchlistHit.dedup_hash == dedup)
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False
    hit = WatchlistHit(
        id=uuid4(),
        organization_id=org_id,
        asset_id=asset_id,
        source_type=source_type,
        source_id=source_id,
        matched_term=matched_term.strip(),
        geo_tier=geo_tier,
        triage_status="new",
        dedup_hash=dedup,
    )
    db.add(hit)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="watchlist_hit.recorded",
        target_type="watchlist_hit",
        target_id=str(hit.id),
        details={"asset_id": str(asset_id), "source_type": source_type, "geo_tier": geo_tier},
    )
    return hit, True


@router.get("/hits/summary", response_model=TriageQueueSummaryResponse)
def get_watchlist_hits_summary(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TriageQueueSummaryResponse:
    """Return deterministic KPI counts for the unified triage queue."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    now = datetime.now(UTC)
    rows = list(
        db.execute(
            select(WatchlistHit).where(WatchlistHit.organization_id == user.organization_id)
        )
        .scalars()
        .all()
    )
    stale_count = sum(1 for r in rows if _compute_sla(r, now)[2])
    return TriageQueueSummaryResponse(
        total=len(rows),
        new_count=sum(1 for r in rows if r.triage_status == "new"),
        triaging_count=sum(1 for r in rows if r.triage_status == "triaging"),
        escalated_count=sum(1 for r in rows if r.triage_status == "escalated"),
        dismissed_count=sum(1 for r in rows if r.triage_status == "dismissed"),
        stale_count=stale_count,
        p1_india_count=sum(1 for r in rows if r.geo_tier == "P1_INDIA"),
        p2_neighbours_count=sum(1 for r in rows if r.geo_tier == "P2_NEIGHBOURS"),
        p3_global_count=sum(1 for r in rows if r.geo_tier == "P3_GLOBAL"),
    )


@router.get("/hits", response_model=list[WatchlistHitResponse])
def list_watchlist_hits(
    geo_tier: GeoTier | None = None,
    triage_status: HitTriageStatus | None = None,
    asset_id: UUID | None = None,
    assigned_user_id: UUID | None = None,
    unassigned: bool = False,
    stale_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[WatchlistHitResponse]:
    """List org-scoped deduplicated watchlist hits with aging/SLA priority sort."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    filters = [WatchlistHit.organization_id == user.organization_id]
    if geo_tier:
        filters.append(WatchlistHit.geo_tier == geo_tier)
    if triage_status:
        filters.append(WatchlistHit.triage_status == triage_status)
    if asset_id:
        filters.append(WatchlistHit.asset_id == asset_id)
    rows = list(db.execute(select(WatchlistHit).where(*filters)).scalars().all())
    if unassigned:
        rows = [r for r in rows if r.assigned_user_id is None]
    elif assigned_user_id is not None:
        rows = [r for r in rows if r.assigned_user_id == assigned_user_id]
    now = datetime.now(UTC)
    enriched = [_hit_to_response(r, now) for r in rows]
    if stale_only:
        enriched = [e for e in enriched if e.is_stale]
    enriched.sort(
        key=lambda e: (
            _GEO_TIER_ORDER.get(e.geo_tier, 9),
            0 if e.is_stale else 1,
            -e.created_at.timestamp(),
        )
    )
    return enriched[:limit]


@router.patch("/hits/{hit_id}", response_model=WatchlistHitResponse)
def update_watchlist_hit(
    hit_id: UUID,
    payload: UpdateWatchlistHitRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> WatchlistHitResponse:
    """Update triage status and/or org-scoped assignee with transition guards."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    hit = db.execute(
        select(WatchlistHit).where(
            WatchlistHit.id == hit_id,
            WatchlistHit.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if hit is None:
        raise HTTPException(status_code=404, detail="Watchlist hit not found.")

    old_status = hit.triage_status
    if payload.triage_status is not None and payload.triage_status != old_status:
        is_privileged = user.role == "admin" or bool(getattr(user, "is_super_admin", False))
        allowed = _ALLOWED_TRANSITIONS.get(old_status, frozenset())
        if payload.triage_status not in allowed and not (
            old_status == "escalated" and is_privileged
        ):
            raise HTTPException(
                status_code=409,
                detail=f"Transition '{old_status}' -> '{payload.triage_status}' is not allowed.",
            )
        hit.triage_status = payload.triage_status

    if payload.unassign:
        hit.assigned_user_id = None
    elif payload.assigned_user_id is not None:
        assignee = db.execute(
            select(User).where(
                User.id == payload.assigned_user_id,
                User.organization_id == user.organization_id,
            )
        ).scalar_one_or_none()
        if assignee is None or not assignee.is_active:
            raise HTTPException(
                status_code=404,
                detail="Active organization assignee not found.",
            )
        hit.assigned_user_id = assignee.id

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="watchlist_hit.triaged",
        target_type="watchlist_hit",
        target_id=str(hit.id),
        details={
            "hit_id": str(hit.id),
            "old_status": old_status,
            "new_status": hit.triage_status,
            "assigned_user_id": str(hit.assigned_user_id) if hit.assigned_user_id else None,
        },
    )
    db.commit()
    return _hit_to_response(hit)


@router.post("/hits/{hit_id}/promote-to-hunt", response_model=PromoteHitToHuntResponse)
def promote_hit_to_hunt(
    hit_id: UUID,
    payload: PromoteHitToHuntRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PromoteHitToHuntResponse:
    """One-click promotion from WatchlistHit to M30-M35 HuntCase (atomic + audited)."""
    _sess, user = auth
    assert user.organization_id is not None
    required_action = "edit" if payload.existing_hunt_case_id is not None else "create"
    if not has_module_action(db, user, "hunting", required_action):
        raise HTTPException(
            status_code=403,
            detail=f"Missing hunting:{required_action} permission.",
        )
    _bind_context(db, user)

    hit = db.execute(
        select(WatchlistHit).where(
            WatchlistHit.id == hit_id,
            WatchlistHit.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if hit is None:
        raise HTTPException(status_code=404, detail="Watchlist hit not found.")

    if hit.linked_hunt_case_id is not None:
        if payload.reuse_existing:
            existing_case = db.execute(
                select(HuntCase).where(
                    HuntCase.id == hit.linked_hunt_case_id,
                    HuntCase.organization_id == user.organization_id,
                )
            ).scalar_one_or_none()
            if existing_case is not None:
                return PromoteHitToHuntResponse(
                    hit_id=str(hit.id),
                    hunt_case_id=str(existing_case.id),
                    case_code=existing_case.case_code,
                    created=False,
                    reused=True,
                    triage_status=hit.triage_status,  # type: ignore[arg-type]
                )
        raise HTTPException(
            status_code=409,
            detail="Watchlist hit is already promoted to a hunt case.",
        )

    created = False
    if payload.existing_hunt_case_id is not None:
        case = db.execute(
            select(HuntCase).where(
                HuntCase.id == payload.existing_hunt_case_id,
                HuntCase.organization_id == user.organization_id,
            )
        ).scalar_one_or_none()
        if case is None or not can_access_record(
            db,
            user,
            organization_id=user.organization_id,
            entity_type="hunt_case",
            entity_id=case.id,
            owner_user_id=getattr(case, "owner_user_id", None),
            visibility=getattr(case, "visibility", "org_wide") or "org_wide",
            require_edit=True,
        ):
            raise HTTPException(status_code=404, detail="Target hunt case not found.")
    else:
        cnt = int(
            db.execute(
                select(func.count(HuntCase.id)).where(
                    HuntCase.organization_id == user.organization_id
                )
            ).scalar_one()
            or 0
        )
        year = datetime.now(UTC).year
        case = HuntCase(
            id=uuid4(),
            organization_id=user.organization_id,
            case_code=f"TNX-HUNT-{year}-{cnt + 1:04d}",
            title=(payload.title or f"[{hit.geo_tier}] Watchlist Hit: {hit.matched_term}")[:240],
            hypothesis=(
                f"Promoted from watchlist_hit={hit.id} "
                f"(source={hit.source_type}:{hit.source_id}, asset={hit.asset_id}). "
                f"Matched term (defanged): {hit.matched_term}. {ATTRIBUTION_CAVEAT}"
            ),
            status="open",
            priority="high" if hit.geo_tier == "P1_INDIA" else "medium",
            classification="tlp_amber",
            owner_user_id=user.id,
        )
        db.add(case)
        db.flush()
        created = True

    hit.triage_status = "escalated"
    hit.linked_hunt_case_id = case.id
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="watchlist_hit.promoted_to_hunt",
        target_type="watchlist_hit",
        target_id=str(hit.id),
        details={
            "hit_id": str(hit.id),
            "hunt_case_id": str(case.id),
            "created": created,
            "geo_tier": hit.geo_tier,
        },
    )
    db.commit()
    return PromoteHitToHuntResponse(
        hit_id=str(hit.id),
        hunt_case_id=str(case.id),
        case_code=case.case_code,
        created=created,
        reused=False,
        triage_status="escalated",
    )


@router.post("/hits", response_model=WatchlistHitResponse, status_code=201)
def create_watchlist_hit(
    payload: CreateWatchlistHitRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> WatchlistHitResponse:
    """Idempotently record a watchlist hit (duplicate dedup_hash returns existing row)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    asset = db.execute(
        select(OrgAsset).where(
            OrgAsset.id == payload.asset_id,
            OrgAsset.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Watchlist asset not found.")
    hit, created = record_watchlist_hit(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        asset_id=payload.asset_id,
        source_type=payload.source_type,
        source_id=payload.source_id,
        matched_term=payload.matched_term,
        geo_tier=payload.geo_tier,
    )
    if created:
        db.commit()
    return _hit_to_response(hit)


@router.get("", response_model=list[AssetResponse])
def list_assets(
    asset_type: AssetType | None = None,
    criticality: AssetCriticality | None = None,
    active_only: bool = True,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[AssetResponse]:
    """List org-scoped crown-jewel and attack-surface watchlist assets."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    filters = [OrgAsset.organization_id == user.organization_id]
    if asset_type:
        filters.append(OrgAsset.asset_type == asset_type)
    if criticality:
        filters.append(OrgAsset.criticality == criticality)
    if active_only:
        filters.append(OrgAsset.is_active.is_(True))

    rows = (
        db.execute(select(OrgAsset).where(*filters).order_by(OrgAsset.created_at.desc()))
        .scalars()
        .all()
    )
    return [_to_response(a) for a in rows]


@router.post("/match", response_model=AssetMatchResponse)
def match_against_watchlist(
    payload: AssetMatchRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AssetMatchResponse:
    """Offline-match IOCs, domains, IPs, or CPEs against the org watchlist."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "analysis", "create"):
        raise HTTPException(status_code=403, detail="Missing analysis:create permission.")
    _bind_context(db, user)

    assets = (
        db.execute(
            select(OrgAsset).where(
                OrgAsset.organization_id == user.organization_id,
                OrgAsset.is_active.is_(True),
            )
        )
        .scalars()
        .all()
    )
    entries = [
        WatchlistEntry(
            asset_id=str(a.id),
            asset_code=a.asset_code,
            asset_type=a.asset_type,
            value=a.value,
            normalized_value=a.normalized_value,
            criticality=a.criticality,
            owner_team=a.owner_team,
        )
        for a in assets
    ]
    raw_hits = match_candidates_against_watchlist(payload.candidates, entries)
    return AssetMatchResponse(
        checked_candidates=len(payload.candidates),
        active_watchlist_count=len(entries),
        total_hits=len(raw_hits),
        hits=[AssetMatchHit(**h) for h in raw_hits],  # type: ignore[arg-type]
    )


@router.post("", response_model=AssetResponse, status_code=201)
def create_asset(
    payload: CreateAssetRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AssetResponse:
    """Register a new crown-jewel or attack-surface asset for monitoring."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    norm = normalize_asset_value(payload.asset_type, payload.value)
    existing = db.execute(
        select(OrgAsset.id).where(
            OrgAsset.organization_id == user.organization_id,
            OrgAsset.asset_type == payload.asset_type,
            OrgAsset.normalized_value == norm,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Asset already exists in watchlist.")

    count = (
        db.execute(
            select(func.count(OrgAsset.id)).where(OrgAsset.organization_id == user.organization_id)
        ).scalar_one()
        or 0
    )
    asset = OrgAsset(
        organization_id=user.organization_id,
        asset_code=f"AST-{count + 1:03d}",
        asset_type=payload.asset_type,
        value=payload.value.strip(),
        normalized_value=norm,
        criticality=payload.criticality,
        geo_tier=payload.geo_tier,
        owner_team=payload.owner_team.strip() if payload.owner_team else None,
        notes=payload.notes.strip() if payload.notes else None,
        is_active=True,
        created_by_user_id=user.id,
    )
    db.add(asset)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="asset.created",
        target_type="org_asset",
        target_id=str(asset.id),
        details={"code": asset.asset_code, "type": asset.asset_type},
    )
    db.commit()
    db.refresh(asset)
    return _to_response(asset)


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: UUID,
    payload: UpdateAssetRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AssetResponse:
    """Update criticality, owner team, notes, or active status of a watchlist asset."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    asset = db.execute(
        select(OrgAsset).where(
            OrgAsset.id == asset_id,
            OrgAsset.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Watchlist asset not found.")

    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(asset, k, v)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="asset.updated",
        target_type="org_asset",
        target_id=str(asset.id),
        details={"code": asset.asset_code, "fields": sorted(updates.keys())},
    )
    db.commit()
    db.refresh(asset)
    return _to_response(asset)


@router.delete("/{asset_id}", status_code=204)
def delete_asset(
    asset_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    """Remove an asset from the org watchlist."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    asset = db.execute(
        select(OrgAsset).where(
            OrgAsset.id == asset_id,
            OrgAsset.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=404, detail="Watchlist asset not found.")

    code = asset.asset_code
    db.delete(asset)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="asset.deleted",
        target_type="org_asset",
        target_id=str(asset_id),
        details={"code": code},
    )
    db.commit()
    return Response(status_code=204)


class AssetExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    export_format: str = Field(default="csv", pattern="^(csv|json)$")


@router.post("/export")
def export_assets_offline(
    payload: AssetExportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    """Export org-scoped watchlist assets as air-gapped CSV (formula-safe) or JSON."""
    _sess, user = auth
    assert user.organization_id is not None
    if not has_module_action(db, user, "collection", "export"):
        raise HTTPException(status_code=403, detail="Missing collection:export permission.")
    _bind_context(db, user)

    rows = (
        db.execute(
            select(OrgAsset)
            .where(OrgAsset.organization_id == user.organization_id)
            .order_by(OrgAsset.asset_code.asc())
        )
        .scalars()
        .all()
    )
    serialized = [
        {
            "asset_code": r.asset_code,
            "asset_type": r.asset_type,
            "value": r.value,
            "criticality": r.criticality,
            "geo_tier": getattr(r, "geo_tier", "P3_GLOBAL"),
            "owner_team": r.owner_team or "",
        }
        for r in rows
    ]
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="assets.exported",
        target_type="org_asset",
        target_id=str(user.organization_id),
        details={"format": payload.export_format, "row_count": len(serialized)},
    )
    db.commit()

    if payload.export_format == "json":
        import json

        return Response(
            content=json.dumps({"items": serialized}, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="threatnex-watchlist.json"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    csv_text = render_defanged_watchlist_csv(serialized)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="threatnex-watchlist.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )
