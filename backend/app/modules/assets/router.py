from __future__ import annotations

import hashlib
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import OrgAsset, User, UserSession, WatchlistHit
from app.db.rls import set_tenant_context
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
    UpdateAssetRequest,
    WatchlistHitResponse,
)
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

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


def _hit_to_response(hit: WatchlistHit) -> WatchlistHitResponse:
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


@router.get("/hits", response_model=list[WatchlistHitResponse])
def list_watchlist_hits(
    geo_tier: GeoTier | None = None,
    triage_status: HitTriageStatus | None = None,
    asset_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[WatchlistHitResponse]:
    """List org-scoped deduplicated watchlist exposure hits."""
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
    rows = list(
        db.execute(
            select(WatchlistHit)
            .where(*filters)
            .order_by(WatchlistHit.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_hit_to_response(r) for r in rows]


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
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AssetMatchResponse:
    """Offline-match IOCs, domains, IPs, or CPEs against the org watchlist."""
    _sess, user = auth
    assert user.organization_id is not None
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
