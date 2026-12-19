from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CampaignLink,
    CertInAdvisory,
    IntelligenceItem,
    MalwareFamily,
    ThreatActor,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.campaigns.schemas import (
    CampaignCreateRequest,
    CampaignDetailResponse,
    CampaignFacets,
    CampaignLinkCreateRequest,
    CampaignLinkResponse,
    CampaignListResponse,
    CampaignResponse,
    CampaignSortOrder,
    CampaignStatus,
    CampaignType,
    CampaignUpdateRequest,
)
from app.modules.campaigns.service import (
    NO_CAMPAIGN_EVIDENCE_LIMITATION,
    _assert_can_write_scope,
    add_campaign_link,
    compute_campaign_facets,
    create_campaign,
    sort_campaign_timeline,
    update_campaign,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/campaigns", tags=["Campaign Intelligence"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _get_visible_campaign(db: Session, org_id: UUID, campaign_id: UUID) -> Campaign:
    row = db.execute(
        select(Campaign)
        .where(Campaign.id == campaign_id)
        .where(
            or_(
                Campaign.organization_id.is_(None),
                Campaign.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Campaign not found.",
        )
    return row


def _to_campaign_response(row: Campaign, *, link_count: int = 0) -> CampaignResponse:
    return CampaignResponse(
        id=str(row.id),
        organization_id=str(row.organization_id) if row.organization_id else None,
        is_shared=row.organization_id is None,
        name=row.name,
        slug=row.slug,
        aliases=list(row.aliases or []),
        campaign_type=row.campaign_type,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        objective=row.objective,
        description=row.description,
        target_sectors=list(row.target_sectors or []),
        target_regions=list(row.target_regions or []),
        cve_ids=list(row.cve_ids or []),
        mitre_techniques=list(row.mitre_techniques or []),
        first_observed_at=row.first_observed_at.isoformat() if row.first_observed_at else None,
        last_observed_at=row.last_observed_at.isoformat() if row.last_observed_at else None,
        confidence=int(row.confidence),
        epistemic_label=row.epistemic_label,
        classification=row.classification,
        link_count=link_count,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


def _resolve_links(
    db: Session,
    org_id: UUID,
    rows: list[CampaignLink],
) -> list[CampaignLinkResponse]:
    actor_ids = {r.threat_actor_id for r in rows if r.threat_actor_id is not None}
    mw_ids = {r.malware_id for r in rows if r.malware_id is not None}
    ioc_ids = {r.ioc_id for r in rows if r.ioc_id is not None}
    intel_ids = {r.intelligence_item_id for r in rows if r.intelligence_item_id is not None}
    certin_ids = {r.certin_advisory_id for r in rows if r.certin_advisory_id is not None}

    actor_map: dict[UUID, ThreatActor] = {}
    if actor_ids:
        actors = list(
            db.execute(
                select(ThreatActor)
                .where(
                    or_(
                        ThreatActor.organization_id.is_(None),
                        ThreatActor.organization_id == org_id,
                    )
                )
                .where(ThreatActor.id.in_(actor_ids))
            )
            .scalars()
            .all()
        )
        actor_map = {x.id: x for x in actors}

    mw_map: dict[UUID, MalwareFamily] = {}
    if mw_ids:
        mws = list(
            db.execute(
                select(MalwareFamily)
                .where(
                    or_(
                        MalwareFamily.organization_id.is_(None),
                        MalwareFamily.organization_id == org_id,
                    )
                )
                .where(MalwareFamily.id.in_(mw_ids))
            )
            .scalars()
            .all()
        )
        mw_map = {x.id: x for x in mws}

    ioc_map: dict[UUID, IOC] = {}
    if ioc_ids:
        iocs = list(
            db.execute(select(IOC).where(IOC.organization_id == org_id).where(IOC.id.in_(ioc_ids)))
            .scalars()
            .all()
        )
        ioc_map = {x.id: x for x in iocs}

    intel_map: dict[UUID, IntelligenceItem] = {}
    if intel_ids:
        items = list(
            db.execute(
                select(IntelligenceItem)
                .where(
                    or_(
                        IntelligenceItem.organization_id.is_(None),
                        IntelligenceItem.organization_id == org_id,
                    )
                )
                .where(IntelligenceItem.id.in_(intel_ids))
            )
            .scalars()
            .all()
        )
        intel_map = {x.id: x for x in items}

    certin_map: dict[UUID, CertInAdvisory] = {}
    if certin_ids:
        advs = list(
            db.execute(
                select(CertInAdvisory)
                .where(
                    or_(
                        CertInAdvisory.organization_id.is_(None),
                        CertInAdvisory.organization_id == org_id,
                    )
                )
                .where(CertInAdvisory.id.in_(certin_ids))
            )
            .scalars()
            .all()
        )
        certin_map = {x.id: x for x in advs}

    out: list[CampaignLinkResponse] = []
    for lnk in rows:
        present = True
        linked_label: str | None = None
        linked_defanged: str | None = None
        linked_ioc_type: str | None = None
        linked_url: str | None = None
        if lnk.link_type == "threat_actor_link":
            if lnk.threat_actor_id is not None and lnk.threat_actor_id in actor_map:
                a = actor_map[lnk.threat_actor_id]
                linked_label = f"{a.name} ({a.slug})"
            else:
                present = False
        elif lnk.link_type == "malware_link":
            if lnk.malware_id is not None and lnk.malware_id in mw_map:
                m = mw_map[lnk.malware_id]
                linked_label = f"{m.name} ({m.slug})"
            else:
                present = False
        elif lnk.link_type == "ioc_link":
            if lnk.ioc_id is not None and lnk.ioc_id in ioc_map:
                ioc = ioc_map[lnk.ioc_id]
                linked_defanged = ioc.defanged_value
                linked_ioc_type = ioc.ioc_type
                linked_label = f"{ioc.ioc_type}: {ioc.defanged_value}"
            else:
                present = False
        elif lnk.link_type == "intel_item":
            if lnk.intelligence_item_id is not None and lnk.intelligence_item_id in intel_map:
                it = intel_map[lnk.intelligence_item_id]
                linked_label = it.title
                linked_url = it.canonical_url
            else:
                present = False
        elif lnk.link_type == "certin_advisory":
            if lnk.certin_advisory_id is not None and lnk.certin_advisory_id in certin_map:
                adv = certin_map[lnk.certin_advisory_id]
                linked_label = f"{adv.advisory_id}: {adv.title}"
                linked_url = adv.original_url
            else:
                present = False

        out.append(
            CampaignLinkResponse(
                id=str(lnk.id),
                organization_id=str(lnk.organization_id) if lnk.organization_id else None,
                campaign_id=str(lnk.campaign_id),
                link_type=lnk.link_type,  # type: ignore[arg-type]
                kill_chain_phase=lnk.kill_chain_phase,  # type: ignore[arg-type]
                threat_actor_id=str(lnk.threat_actor_id) if lnk.threat_actor_id else None,
                malware_id=str(lnk.malware_id) if lnk.malware_id else None,
                ioc_id=str(lnk.ioc_id) if lnk.ioc_id else None,
                intelligence_item_id=(
                    str(lnk.intelligence_item_id) if lnk.intelligence_item_id else None
                ),
                certin_advisory_id=str(lnk.certin_advisory_id) if lnk.certin_advisory_id else None,
                source_name=lnk.source_name,
                source_reference_url=lnk.source_reference_url,
                summary=lnk.summary,
                confidence=int(lnk.confidence),
                epistemic_label=lnk.epistemic_label,
                event_at=lnk.event_at.isoformat() if lnk.event_at else None,
                source_record_present=present,
                linked_label=linked_label,
                linked_defanged_value=linked_defanged,
                linked_ioc_type=linked_ioc_type,
                linked_url=linked_url,
                created_at=lnk.created_at.isoformat(),
            )
        )
    return out


@router.get("", response_model=CampaignListResponse)
def list_campaigns(
    search: str | None = Query(default=None, max_length=200),
    campaign_type: CampaignType | None = Query(default=None),  # noqa: B008
    campaign_status: CampaignStatus | None = Query(default=None, alias="status"),  # noqa: B008
    target_region: str | None = Query(default=None, max_length=80),
    target_sector: str | None = Query(default=None, max_length=80),
    cve_id: str | None = Query(default=None, max_length=32),
    mitre_technique: str | None = Query(default=None, max_length=32),
    min_confidence: int = Query(default=0, ge=0, le=100),
    sort: CampaignSortOrder = Query(default="updated_desc"),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CampaignListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_rows = list(
        db.execute(
            select(Campaign).where(
                or_(
                    Campaign.organization_id.is_(None),
                    Campaign.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    all_links = list(
        db.execute(
            select(CampaignLink).where(
                or_(
                    CampaignLink.organization_id.is_(None),
                    CampaignLink.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    link_counts = Counter(lnk.campaign_id for lnk in all_links)

    norm_search = search.strip().lower() if search else None
    norm_region = target_region.strip().lower() if target_region else None
    norm_sector = target_sector.strip().lower() if target_sector else None
    norm_cve = cve_id.strip().upper() if cve_id else None
    norm_mitre = mitre_technique.strip().upper() if mitre_technique else None

    filtered: list[Campaign] = []
    for row in all_rows:
        if campaign_type is not None and row.campaign_type != campaign_type:
            continue
        if campaign_status is not None and row.status != campaign_status:
            continue
        if int(row.confidence) < min_confidence:
            continue
        if norm_region and not any(norm_region in r.lower() for r in (row.target_regions or [])):
            continue
        if norm_sector and not any(norm_sector in s.lower() for s in (row.target_sectors or [])):
            continue
        if norm_cve and norm_cve not in {c.upper() for c in (row.cve_ids or [])}:
            continue
        if norm_mitre and norm_mitre not in {t.upper() for t in (row.mitre_techniques or [])}:
            continue
        if norm_search:
            haystack = " ".join(
                [
                    row.name,
                    row.slug,
                    row.objective or "",
                    row.description or "",
                    " ".join(row.aliases or []),
                    " ".join(row.target_sectors or []),
                    " ".join(row.target_regions or []),
                ]
            ).lower()
            if norm_search not in haystack:
                continue
        filtered.append(row)

    if sort == "name_asc":
        filtered.sort(key=lambda r: r.name.lower())
    elif sort == "confidence_desc":
        filtered.sort(key=lambda r: (int(r.confidence), r.updated_at), reverse=True)
    else:
        filtered.sort(key=lambda r: r.updated_at, reverse=True)

    page = filtered[offset : offset + limit]
    facets = compute_campaign_facets(all_rows, len(all_links))
    return CampaignListResponse(
        items=[_to_campaign_response(r, link_count=link_counts.get(r.id, 0)) for r in page],
        total=len(filtered),
        limit=limit,
        offset=offset,
        facets=CampaignFacets(**facets),  # type: ignore[arg-type]
    )


@router.get("/{campaign_id}", response_model=CampaignDetailResponse)
def get_campaign_detail(
    campaign_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CampaignDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id
    campaign = _get_visible_campaign(db, org_id, campaign_id)
    raw_links = list(
        db.execute(
            select(CampaignLink)
            .where(CampaignLink.campaign_id == campaign.id)
            .where(
                or_(
                    CampaignLink.organization_id.is_(None),
                    CampaignLink.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    ordered = sort_campaign_timeline(raw_links)
    resolved = _resolve_links(db, org_id, ordered)
    by_type = dict(sorted(Counter(r.link_type for r in resolved).items()))
    by_phase = dict(sorted(Counter(r.kill_chain_phase for r in resolved).items()))
    base = _to_campaign_response(campaign, link_count=len(resolved))
    has_ev = len(resolved) > 0
    return CampaignDetailResponse(
        **base.model_dump(),
        links=resolved,
        by_link_type=by_type,
        by_kill_chain_phase=by_phase,
        has_campaign_evidence=has_ev,
        evidence_limitation_notice=None if has_ev else NO_CAMPAIGN_EVIDENCE_LIMITATION,
    )


@router.post("", response_model=CampaignResponse, status_code=status.HTTP_201_CREATED)
def post_campaign(
    payload: CampaignCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CampaignResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_campaign(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_campaign_response(row, link_count=0)


@router.patch("/{campaign_id}", response_model=CampaignResponse)
def patch_campaign(
    campaign_id: UUID,
    payload: CampaignUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CampaignResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_campaign(db, user.organization_id, campaign_id)
    updated = update_campaign(
        db,
        row=row,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_campaign_response(updated, link_count=0)


@router.delete("/{campaign_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_campaign(
    campaign_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_campaign(db, user.organization_id, campaign_id)
    _assert_can_write_scope(user.role, row.organization_id, user.organization_id)
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="campaign.deleted",
        target_type="campaign",
        target_id=str(row.id),
        details={"slug": row.slug, "is_shared": row.organization_id is None},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{campaign_id}/links",
    response_model=CampaignLinkResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_campaign_link(
    campaign_id: UUID,
    payload: CampaignLinkCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CampaignLinkResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    campaign = _get_visible_campaign(db, user.organization_id, campaign_id)
    link = add_campaign_link(
        db,
        campaign=campaign,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _resolve_links(db, user.organization_id, [link])[0]


@router.delete(
    "/{campaign_id}/links/{link_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_campaign_link(
    campaign_id: UUID,
    link_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _get_visible_campaign(db, user.organization_id, campaign_id)
    lnk = db.execute(
        select(CampaignLink)
        .where(CampaignLink.id == link_id)
        .where(CampaignLink.campaign_id == campaign_id)
        .where(
            or_(
                CampaignLink.organization_id.is_(None),
                CampaignLink.organization_id == user.organization_id,
            )
        )
    ).scalar_one_or_none()
    if lnk is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Campaign link not found.",
        )
    _assert_can_write_scope(user.role, lnk.organization_id, user.organization_id)
    db.delete(lnk)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="campaign.link_deleted",
        target_type="campaign",
        target_id=str(campaign_id),
        details={"link_id": str(lnk.id), "link_type": lnk.link_type},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
