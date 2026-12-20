from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    IntelligenceItem,
    MalwareFamily,
    ThreatActor,
    User,
    UserSession,
    Vulnerability,
    VulnerabilityLink,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission
from app.modules.vulnerabilities.schemas import (
    ExploitationStatus,
    RemediationStatus,
    SyncVulnerabilitiesRequest,
    SyncVulnerabilitiesResponse,
    VulnerabilityCreateRequest,
    VulnerabilityDetailResponse,
    VulnerabilityFacets,
    VulnerabilityLinkCreateRequest,
    VulnerabilityLinkResponse,
    VulnerabilityListResponse,
    VulnerabilityResponse,
    VulnerabilityUpdateRequest,
    VulnSeverity,
    VulnSortOrder,
)
from app.modules.vulnerabilities.service import (
    _assert_can_write_scope,
    add_vulnerability_link,
    build_vuln_limitations,
    compute_vuln_facets,
    create_vulnerability,
    sync_vulnerabilities_from_sources,
    update_vulnerability,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Intelligence"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _get_visible_vuln(db: Session, org_id: UUID, vuln_id: UUID) -> Vulnerability:
    row = db.execute(
        select(Vulnerability)
        .where(Vulnerability.id == vuln_id)
        .where(
            or_(
                Vulnerability.organization_id.is_(None),
                Vulnerability.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found.",
        )
    return row


def _to_vuln_response(row: Vulnerability, *, link_count: int = 0) -> VulnerabilityResponse:
    return VulnerabilityResponse(
        id=str(row.id),
        organization_id=str(row.organization_id) if row.organization_id else None,
        is_shared=row.organization_id is None,
        cve_id=row.cve_id,
        title=row.title,
        description=row.description,
        severity=row.severity,  # type: ignore[arg-type]
        cvss_score=row.cvss_score,
        cvss_vector=row.cvss_vector,
        cwe_ids=list(row.cwe_ids or []),
        affected_vendors=list(row.affected_vendors or []),
        affected_products=list(row.affected_products or []),
        exploitation_status=row.exploitation_status,  # type: ignore[arg-type]
        is_kev=bool(row.is_kev),
        kev_due_date=row.kev_due_date.isoformat() if row.kev_due_date else None,
        epss_score=getattr(row, "epss_score", None),
        epss_percentile=getattr(row, "epss_percentile", None),
        epss_date=row.epss_date.isoformat() if getattr(row, "epss_date", None) else None,
        epss_updated_at=(
            row.epss_updated_at.isoformat() if getattr(row, "epss_updated_at", None) else None
        ),
        remediation_status=row.remediation_status,  # type: ignore[arg-type]
        remediation_notes=row.remediation_notes,
        source_name=row.source_name,
        source_reference_url=row.source_reference_url,
        published_at=row.published_at.isoformat() if row.published_at else None,
        last_modified_at=row.last_modified_at.isoformat() if row.last_modified_at else None,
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
    rows: list[VulnerabilityLink],
) -> list[VulnerabilityLinkResponse]:
    certin_ids = {r.certin_advisory_id for r in rows if r.certin_advisory_id is not None}
    intel_ids = {r.intelligence_item_id for r in rows if r.intelligence_item_id is not None}
    camp_ids = {r.campaign_id for r in rows if r.campaign_id is not None}
    actor_ids = {r.threat_actor_id for r in rows if r.threat_actor_id is not None}
    mw_ids = {r.malware_id for r in rows if r.malware_id is not None}
    ioc_ids = {r.ioc_id for r in rows if r.ioc_id is not None}

    def _load_hybrid(model: object, ids: set[UUID]) -> dict[UUID, object]:
        if not ids:
            return {}
        recs = list(
            db.execute(
                select(model)  # type: ignore[arg-type]
                .where(
                    or_(
                        model.organization_id.is_(None),  # type: ignore[attr-defined]
                        model.organization_id == org_id,  # type: ignore[attr-defined]
                    )
                )
                .where(model.id.in_(ids))  # type: ignore[attr-defined]
            )
            .scalars()
            .all()
        )
        return {x.id: x for x in recs}

    certin_map = _load_hybrid(CertInAdvisory, certin_ids)
    intel_map = _load_hybrid(IntelligenceItem, intel_ids)
    camp_map = _load_hybrid(Campaign, camp_ids)
    actor_map = _load_hybrid(ThreatActor, actor_ids)
    mw_map = _load_hybrid(MalwareFamily, mw_ids)

    ioc_map: dict[UUID, IOC] = {}
    if ioc_ids:
        iocs = list(
            db.execute(select(IOC).where(IOC.organization_id == org_id).where(IOC.id.in_(ioc_ids)))
            .scalars()
            .all()
        )
        ioc_map = {x.id: x for x in iocs}

    out: list[VulnerabilityLinkResponse] = []
    for lnk in rows:
        present = True
        linked_label: str | None = None
        linked_defanged: str | None = None
        linked_ioc_type: str | None = None
        linked_url: str | None = None
        if lnk.link_type == "certin_advisory":
            adv = certin_map.get(lnk.certin_advisory_id) if lnk.certin_advisory_id else None
            if adv is not None:
                linked_label = f"{adv.advisory_id}: {adv.title}"  # type: ignore[attr-defined]
                linked_url = adv.original_url  # type: ignore[attr-defined]
            else:
                present = False
        elif lnk.link_type == "intel_item":
            it = intel_map.get(lnk.intelligence_item_id) if lnk.intelligence_item_id else None
            if it is not None:
                linked_label = it.title  # type: ignore[attr-defined]
                linked_url = it.canonical_url  # type: ignore[attr-defined]
            else:
                present = False
        elif lnk.link_type == "campaign_link":
            c = camp_map.get(lnk.campaign_id) if lnk.campaign_id else None
            if c is not None:
                linked_label = f"{c.name} ({c.slug})"  # type: ignore[attr-defined]
            else:
                present = False
        elif lnk.link_type == "threat_actor_link":
            a = actor_map.get(lnk.threat_actor_id) if lnk.threat_actor_id else None
            if a is not None:
                linked_label = f"{a.name} ({a.slug})"  # type: ignore[attr-defined]
            else:
                present = False
        elif lnk.link_type == "malware_link":
            m = mw_map.get(lnk.malware_id) if lnk.malware_id else None
            if m is not None:
                linked_label = f"{m.name} ({m.slug})"  # type: ignore[attr-defined]
            else:
                present = False
        elif lnk.link_type == "ioc_link":
            ioc = ioc_map.get(lnk.ioc_id) if lnk.ioc_id else None
            if ioc is not None:
                linked_defanged = ioc.defanged_value
                linked_ioc_type = ioc.ioc_type
                linked_label = f"{ioc.ioc_type}: {ioc.defanged_value}"
            else:
                present = False

        out.append(
            VulnerabilityLinkResponse(
                id=str(lnk.id),
                organization_id=str(lnk.organization_id) if lnk.organization_id else None,
                vulnerability_id=str(lnk.vulnerability_id),
                link_type=lnk.link_type,  # type: ignore[arg-type]
                certin_advisory_id=str(lnk.certin_advisory_id) if lnk.certin_advisory_id else None,
                intelligence_item_id=(
                    str(lnk.intelligence_item_id) if lnk.intelligence_item_id else None
                ),
                campaign_id=str(lnk.campaign_id) if lnk.campaign_id else None,
                threat_actor_id=str(lnk.threat_actor_id) if lnk.threat_actor_id else None,
                malware_id=str(lnk.malware_id) if lnk.malware_id else None,
                ioc_id=str(lnk.ioc_id) if lnk.ioc_id else None,
                source_name=lnk.source_name,
                source_reference_url=lnk.source_reference_url,
                summary=lnk.summary,
                confidence=int(lnk.confidence),
                epistemic_label=lnk.epistemic_label,
                observed_at=lnk.observed_at.isoformat() if lnk.observed_at else None,
                source_record_present=present,
                linked_label=linked_label,
                linked_defanged_value=linked_defanged,
                linked_ioc_type=linked_ioc_type,
                linked_url=linked_url,
                created_at=lnk.created_at.isoformat(),
            )
        )
    return out


@router.get("", response_model=VulnerabilityListResponse)
def list_vulnerabilities(
    search: str | None = Query(default=None, max_length=200),
    severity: VulnSeverity | None = Query(default=None),  # noqa: B008
    exploitation_status: ExploitationStatus | None = Query(default=None),  # noqa: B008
    is_kev: bool | None = Query(default=None),
    remediation_status: RemediationStatus | None = Query(default=None),  # noqa: B008
    vendor: str | None = Query(default=None, max_length=80),
    product: str | None = Query(default=None, max_length=80),
    cwe_id: str | None = Query(default=None, max_length=32),
    min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
    sort: VulnSortOrder = Query(default="updated_desc"),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_rows = list(
        db.execute(
            select(Vulnerability).where(
                or_(
                    Vulnerability.organization_id.is_(None),
                    Vulnerability.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    all_links = list(
        db.execute(
            select(VulnerabilityLink).where(
                or_(
                    VulnerabilityLink.organization_id.is_(None),
                    VulnerabilityLink.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    link_counts = Counter(lnk.vulnerability_id for lnk in all_links)

    norm_search = search.strip().lower() if search else None
    norm_vendor = vendor.strip().lower() if vendor else None
    norm_product = product.strip().lower() if product else None
    norm_cwe = cwe_id.strip().upper() if cwe_id else None

    filtered: list[Vulnerability] = []
    for row in all_rows:
        if severity is not None and row.severity != severity:
            continue
        if exploitation_status is not None and row.exploitation_status != exploitation_status:
            continue
        if is_kev is not None and bool(row.is_kev) != is_kev:
            continue
        if remediation_status is not None and row.remediation_status != remediation_status:
            continue
        if min_cvss is not None and (row.cvss_score is None or row.cvss_score < min_cvss):
            continue
        if norm_vendor and not any(norm_vendor in v.lower() for v in (row.affected_vendors or [])):
            continue
        if norm_product and not any(
            norm_product in p.lower() for p in (row.affected_products or [])
        ):
            continue
        if norm_cwe and norm_cwe not in {c.upper() for c in (row.cwe_ids or [])}:
            continue
        if norm_search:
            haystack = " ".join(
                [
                    row.cve_id,
                    row.title,
                    row.description or "",
                    row.remediation_notes or "",
                    " ".join(row.affected_vendors or []),
                    " ".join(row.affected_products or []),
                ]
            ).lower()
            if norm_search not in haystack:
                continue
        filtered.append(row)

    if sort == "cve_asc":
        filtered.sort(key=lambda r: r.cve_id)
    elif sort == "cvss_desc":
        filtered.sort(
            key=lambda r: (r.cvss_score is not None, r.cvss_score or -1.0, r.updated_at),
            reverse=True,
        )
    else:
        filtered.sort(key=lambda r: r.updated_at, reverse=True)

    page = filtered[offset : offset + limit]
    facets = compute_vuln_facets(all_rows, len(all_links))
    return VulnerabilityListResponse(
        items=[_to_vuln_response(r, link_count=link_counts.get(r.id, 0)) for r in page],
        total=len(filtered),
        limit=limit,
        offset=offset,
        facets=VulnerabilityFacets(**facets),  # type: ignore[arg-type]
    )


@router.post("/sync-from-sources", response_model=SyncVulnerabilitiesResponse)
def post_sync_vulnerabilities(
    payload: SyncVulnerabilitiesRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SyncVulnerabilitiesResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    stats = sync_vulnerabilities_from_sources(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        is_shared=payload.is_shared,
    )
    return SyncVulnerabilitiesResponse(**stats)  # type: ignore[arg-type]


@router.get("/{vuln_id}", response_model=VulnerabilityDetailResponse)
def get_vulnerability_detail(
    vuln_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id
    vuln = _get_visible_vuln(db, org_id, vuln_id)
    link_rows = list(
        db.execute(
            select(VulnerabilityLink)
            .where(VulnerabilityLink.vulnerability_id == vuln.id)
            .where(
                or_(
                    VulnerabilityLink.organization_id.is_(None),
                    VulnerabilityLink.organization_id == org_id,
                )
            )
            .order_by(VulnerabilityLink.created_at.desc(), VulnerabilityLink.id.desc())
        )
        .scalars()
        .all()
    )
    resolved = _resolve_links(db, org_id, link_rows)
    base = _to_vuln_response(vuln, link_count=len(resolved))
    return VulnerabilityDetailResponse(
        **base.model_dump(),
        links=resolved,
        has_evidence_links=len(resolved) > 0,
        limitations=build_vuln_limitations(vuln, len(resolved)),
    )


@router.post("", response_model=VulnerabilityResponse, status_code=status.HTTP_201_CREATED)
def post_vulnerability(
    payload: VulnerabilityCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_vulnerability(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_vuln_response(row, link_count=0)


@router.patch("/{vuln_id}", response_model=VulnerabilityResponse)
def patch_vulnerability(
    vuln_id: UUID,
    payload: VulnerabilityUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_vuln(db, user.organization_id, vuln_id)
    updated = update_vulnerability(
        db,
        row=row,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_vuln_response(updated, link_count=0)


@router.delete("/{vuln_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vulnerability(
    vuln_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_visible_vuln(db, user.organization_id, vuln_id)
    _assert_can_write_scope(user.role, row.organization_id, user.organization_id)
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="vulnerability.deleted",
        target_type="vulnerability",
        target_id=str(row.id),
        details={"cve_id": row.cve_id, "is_shared": row.organization_id is None},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{vuln_id}/links",
    response_model=VulnerabilityLinkResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_vulnerability_link(
    vuln_id: UUID,
    payload: VulnerabilityLinkCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityLinkResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    vuln = _get_visible_vuln(db, user.organization_id, vuln_id)
    lnk = add_vulnerability_link(
        db,
        vuln=vuln,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _resolve_links(db, user.organization_id, [lnk])[0]


@router.delete(
    "/{vuln_id}/links/{link_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_vulnerability_link(
    vuln_id: UUID,
    link_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _get_visible_vuln(db, user.organization_id, vuln_id)
    lnk = db.execute(
        select(VulnerabilityLink)
        .where(VulnerabilityLink.id == link_id)
        .where(VulnerabilityLink.vulnerability_id == vuln_id)
        .where(
            or_(
                VulnerabilityLink.organization_id.is_(None),
                VulnerabilityLink.organization_id == user.organization_id,
            )
        )
    ).scalar_one_or_none()
    if lnk is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability link not found.",
        )
    _assert_can_write_scope(user.role, lnk.organization_id, user.organization_id)
    db.delete(lnk)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="vulnerability.link_deleted",
        target_type="vulnerability",
        target_id=str(vuln_id),
        details={"link_id": str(lnk.id), "link_type": lnk.link_type},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
