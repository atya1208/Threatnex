from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    CertInAdvisory,
    IntelligenceItem,
    ThreatActor,
    ThreatActorEvidence,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.threat_actors.schemas import (
    ActivityStatus,
    ActorSortOrder,
    ActorType,
    EvidenceCreateRequest,
    EvidenceResponse,
    PrimaryMotivation,
    ThreatActorCreateRequest,
    ThreatActorDetailResponse,
    ThreatActorFacets,
    ThreatActorListResponse,
    ThreatActorResponse,
    ThreatActorUpdateRequest,
)
from app.modules.threat_actors.service import (
    NO_EVIDENCE_LIMITATION,
    _assert_can_write_scope,
    add_actor_evidence,
    compute_actor_facets,
    create_threat_actor,
    update_threat_actor,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/threat-actors", tags=["Threat Actor Intelligence"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _get_visible_actor(db: Session, org_id: UUID, actor_id: UUID) -> ThreatActor:
    row = db.execute(
        select(ThreatActor)
        .where(ThreatActor.id == actor_id)
        .where(
            or_(
                ThreatActor.organization_id.is_(None),
                ThreatActor.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat actor not found.",
        )
    return row


def _to_actor_response(row: ThreatActor, *, evidence_count: int = 0) -> ThreatActorResponse:
    return ThreatActorResponse(
        id=str(row.id),
        organization_id=str(row.organization_id) if row.organization_id else None,
        is_shared=row.organization_id is None,
        name=row.name,
        slug=row.slug,
        aliases=list(row.aliases or []),
        actor_type=row.actor_type,  # type: ignore[arg-type]
        sophistication=row.sophistication,  # type: ignore[arg-type]
        primary_motivation=row.primary_motivation,  # type: ignore[arg-type]
        suspected_origin=row.suspected_origin,
        target_sectors=list(row.target_sectors or []),
        target_regions=list(row.target_regions or []),
        mitre_techniques=list(row.mitre_techniques or []),
        description=row.description,
        activity_status=row.activity_status,  # type: ignore[arg-type]
        first_seen_at=row.first_seen_at.isoformat() if row.first_seen_at else None,
        last_seen_at=row.last_seen_at.isoformat() if row.last_seen_at else None,
        attribution_confidence=int(row.attribution_confidence),
        epistemic_label=row.epistemic_label,
        classification=row.classification,
        evidence_count=evidence_count,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


def _resolve_evidence_list(
    db: Session,
    org_id: UUID,
    rows: list[ThreatActorEvidence],
) -> list[EvidenceResponse]:
    ioc_ids = {r.ioc_id for r in rows if r.ioc_id is not None}
    intel_ids = {r.intelligence_item_id for r in rows if r.intelligence_item_id is not None}
    certin_ids = {r.certin_advisory_id for r in rows if r.certin_advisory_id is not None}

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

    out: list[EvidenceResponse] = []
    for ev in rows:
        present = True
        linked_label: str | None = None
        linked_defanged: str | None = None
        linked_ioc_type: str | None = None
        linked_url: str | None = None
        if ev.evidence_type == "ioc_link":
            if ev.ioc_id is not None and ev.ioc_id in ioc_map:
                ioc = ioc_map[ev.ioc_id]
                linked_defanged = ioc.defanged_value
                linked_ioc_type = ioc.ioc_type
                linked_label = f"{ioc.ioc_type}: {ioc.defanged_value}"
            else:
                present = False
        elif ev.evidence_type == "intel_item":
            if ev.intelligence_item_id is not None and ev.intelligence_item_id in intel_map:
                it = intel_map[ev.intelligence_item_id]
                linked_label = it.title
                linked_url = it.canonical_url
            else:
                present = False
        elif ev.evidence_type == "certin_advisory":
            if ev.certin_advisory_id is not None and ev.certin_advisory_id in certin_map:
                adv = certin_map[ev.certin_advisory_id]
                linked_label = f"{adv.advisory_id}: {adv.title}"
                linked_url = adv.original_url
            else:
                present = False

        out.append(
            EvidenceResponse(
                id=str(ev.id),
                organization_id=str(ev.organization_id) if ev.organization_id else None,
                actor_id=str(ev.actor_id),
                evidence_type=ev.evidence_type,  # type: ignore[arg-type]
                ioc_id=str(ev.ioc_id) if ev.ioc_id else None,
                intelligence_item_id=(
                    str(ev.intelligence_item_id) if ev.intelligence_item_id else None
                ),
                certin_advisory_id=str(ev.certin_advisory_id) if ev.certin_advisory_id else None,
                source_name=ev.source_name,
                source_reference_url=ev.source_reference_url,
                summary=ev.summary,
                confidence=int(ev.confidence),
                epistemic_label=ev.epistemic_label,
                observed_at=ev.observed_at.isoformat() if ev.observed_at else None,
                source_record_present=present,
                linked_label=linked_label,
                linked_defanged_value=linked_defanged,
                linked_ioc_type=linked_ioc_type,
                linked_url=linked_url,
                created_at=ev.created_at.isoformat(),
            )
        )
    return out


@router.get("", response_model=ThreatActorListResponse)
def list_threat_actors(
    search: str | None = Query(default=None, max_length=200),
    actor_type: ActorType | None = Query(default=None),  # noqa: B008
    primary_motivation: PrimaryMotivation | None = Query(default=None),  # noqa: B008
    activity_status: ActivityStatus | None = Query(default=None),  # noqa: B008
    target_region: str | None = Query(default=None, max_length=80),
    target_sector: str | None = Query(default=None, max_length=80),
    mitre_technique: str | None = Query(default=None, max_length=32),
    min_confidence: int = Query(default=0, ge=0, le=100),
    sort: ActorSortOrder = Query(default="updated_desc"),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ThreatActorListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_actors = list(
        db.execute(
            select(ThreatActor).where(
                or_(
                    ThreatActor.organization_id.is_(None),
                    ThreatActor.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    all_ev = list(
        db.execute(
            select(ThreatActorEvidence).where(
                or_(
                    ThreatActorEvidence.organization_id.is_(None),
                    ThreatActorEvidence.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    ev_counts = Counter(e.actor_id for e in all_ev)

    norm_search = search.strip().lower() if search else None
    norm_region = target_region.strip().lower() if target_region else None
    norm_sector = target_sector.strip().lower() if target_sector else None
    norm_mitre = mitre_technique.strip().upper() if mitre_technique else None

    filtered: list[ThreatActor] = []
    for row in all_actors:
        if actor_type is not None and row.actor_type != actor_type:
            continue
        if primary_motivation is not None and row.primary_motivation != primary_motivation:
            continue
        if activity_status is not None and row.activity_status != activity_status:
            continue
        if int(row.attribution_confidence) < min_confidence:
            continue
        if norm_region and not any(norm_region in r.lower() for r in (row.target_regions or [])):
            continue
        if norm_sector and not any(norm_sector in s.lower() for s in (row.target_sectors or [])):
            continue
        if norm_mitre and norm_mitre not in {t.upper() for t in (row.mitre_techniques or [])}:
            continue
        if norm_search:
            haystack = " ".join(
                [
                    row.name,
                    row.slug,
                    row.description or "",
                    row.suspected_origin or "",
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
        filtered.sort(key=lambda r: (int(r.attribution_confidence), r.updated_at), reverse=True)
    else:
        filtered.sort(key=lambda r: r.updated_at, reverse=True)

    page = filtered[offset : offset + limit]
    facets = compute_actor_facets(all_actors, len(all_ev))
    return ThreatActorListResponse(
        items=[_to_actor_response(r, evidence_count=ev_counts.get(r.id, 0)) for r in page],
        total=len(filtered),
        limit=limit,
        offset=offset,
        facets=ThreatActorFacets(**facets),  # type: ignore[arg-type]
    )


@router.get("/{actor_id}", response_model=ThreatActorDetailResponse)
def get_threat_actor_detail(
    actor_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ThreatActorDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id
    actor = _get_visible_actor(db, org_id, actor_id)
    ev_rows = list(
        db.execute(
            select(ThreatActorEvidence)
            .where(ThreatActorEvidence.actor_id == actor.id)
            .where(
                or_(
                    ThreatActorEvidence.organization_id.is_(None),
                    ThreatActorEvidence.organization_id == org_id,
                )
            )
            .order_by(ThreatActorEvidence.created_at.desc(), ThreatActorEvidence.id.desc())
        )
        .scalars()
        .all()
    )
    resolved = _resolve_evidence_list(db, org_id, ev_rows)
    base = _to_actor_response(actor, evidence_count=len(resolved))
    has_ev = len(resolved) > 0
    return ThreatActorDetailResponse(
        **base.model_dump(),
        evidence=resolved,
        has_attribution_evidence=has_ev,
        attribution_limitation_notice=None if has_ev else NO_EVIDENCE_LIMITATION,
    )


@router.post("", response_model=ThreatActorResponse, status_code=status.HTTP_201_CREATED)
def post_threat_actor(
    payload: ThreatActorCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ThreatActorResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_threat_actor(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_actor_response(row, evidence_count=0)


@router.patch("/{actor_id}", response_model=ThreatActorResponse)
def patch_threat_actor(
    actor_id: UUID,
    payload: ThreatActorUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ThreatActorResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_actor(db, user.organization_id, actor_id)
    updated = update_threat_actor(
        db,
        row=row,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_actor_response(updated, evidence_count=0)


@router.delete("/{actor_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_threat_actor(
    actor_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_actor(db, user.organization_id, actor_id)
    _assert_can_write_scope(user.role, row.organization_id, user.organization_id)
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="threat_actor.deleted",
        target_type="threat_actor",
        target_id=str(row.id),
        details={"slug": row.slug, "is_shared": row.organization_id is None},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{actor_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_threat_actor_evidence(
    actor_id: UUID,
    payload: EvidenceCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EvidenceResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    actor = _get_visible_actor(db, user.organization_id, actor_id)
    ev = add_actor_evidence(
        db,
        actor=actor,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _resolve_evidence_list(db, user.organization_id, [ev])[0]


@router.delete(
    "/{actor_id}/evidence/{evidence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_threat_actor_evidence(
    actor_id: UUID,
    evidence_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _get_visible_actor(db, user.organization_id, actor_id)
    ev = db.execute(
        select(ThreatActorEvidence)
        .where(ThreatActorEvidence.id == evidence_id)
        .where(ThreatActorEvidence.actor_id == actor_id)
        .where(
            or_(
                ThreatActorEvidence.organization_id.is_(None),
                ThreatActorEvidence.organization_id == user.organization_id,
            )
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attribution evidence not found.",
        )
    _assert_can_write_scope(user.role, ev.organization_id, user.organization_id)
    db.delete(ev)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="threat_actor.evidence_deleted",
        target_type="threat_actor",
        target_id=str(actor_id),
        details={"evidence_id": str(ev.id), "evidence_type": ev.evidence_type},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
