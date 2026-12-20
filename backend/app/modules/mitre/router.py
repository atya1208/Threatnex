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
    HuntCase,
    IntelligenceItem,
    MalwareFamily,
    MitreMapping,
    MitreTactic,
    MitreTechnique,
    ThreatActor,
    User,
    UserSession,
    Vulnerability,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.mitre.catalog_seed import (
    ATTACK_VERSION,
    CATALOG_SCOPE_STARTER,
    STARTER_SCOPE_NOTE,
)
from app.modules.mitre.schemas import (
    CreateMitreMappingRequest,
    EntityArrayRefItem,
    MatrixTacticColumn,
    MatrixTechniqueItem,
    MitreDomain,
    MitreMappingResponse,
    MitreMatrixResponse,
    SeedCatalogResponse,
    StixImportRequest,
    StixImportResponse,
    TechniqueDetailResponse,
)
from app.modules.mitre.service import (
    collect_entity_array_counts,
    create_mitre_mapping,
    seed_starter_catalog,
)
from app.modules.mitre.stix_importer import import_stix_bundle_detailed
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/mitre", tags=["MITRE ATT&CK Explorer"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _resolve_mapping_targets(
    db: Session,
    org_id: UUID,
    rows: list[MitreMapping],
) -> list[MitreMappingResponse]:
    ta_ids = {r.threat_actor_id for r in rows if r.threat_actor_id}
    mw_ids = {r.malware_id for r in rows if r.malware_id}
    cmp_ids = {r.campaign_id for r in rows if r.campaign_id}
    vuln_ids = {r.vulnerability_id for r in rows if r.vulnerability_id}
    ioc_ids = {r.ioc_id for r in rows if r.ioc_id}
    it_ids = {r.intelligence_item_id for r in rows if r.intelligence_item_id}
    adv_ids = {r.certin_advisory_id for r in rows if r.certin_advisory_id}
    hc_ids = {r.hunt_case_id for r in rows if r.hunt_case_id}

    def _load(model: object, ids: set[UUID], *, hybrid: bool = True) -> dict[UUID, object]:
        if not ids:
            return {}
        q = select(model).where(model.id.in_(ids))  # type: ignore[attr-defined, arg-type]
        if hybrid:
            q = q.where(
                or_(
                    model.organization_id.is_(None),  # type: ignore[attr-defined]
                    model.organization_id == org_id,  # type: ignore[attr-defined]
                )
            )
        else:
            q = q.where(model.organization_id == org_id)  # type: ignore[attr-defined]
        return {obj.id: obj for obj in db.execute(q).scalars().all()}  # type: ignore[attr-defined]

    ta_map = _load(ThreatActor, ta_ids)
    mw_map = _load(MalwareFamily, mw_ids)
    cmp_map = _load(Campaign, cmp_ids)
    v_map = _load(Vulnerability, vuln_ids)
    ioc_map = _load(IOC, ioc_ids, hybrid=False)
    it_map = _load(IntelligenceItem, it_ids)
    adv_map = _load(CertInAdvisory, adv_ids)
    hc_map = _load(HuntCase, hc_ids, hybrid=False)

    out: list[MitreMappingResponse] = []
    for r in rows:
        target_id: UUID | None = None
        label: str | None = None
        defanged: str | None = None
        present = False
        if r.entity_type == "threat_actor" and r.threat_actor_id:
            target_id = r.threat_actor_id
            obj = ta_map.get(target_id)
            if obj:
                present = True
                label = obj.name  # type: ignore[attr-defined]
        elif r.entity_type == "malware" and r.malware_id:
            target_id = r.malware_id
            obj = mw_map.get(target_id)
            if obj:
                present = True
                label = obj.name  # type: ignore[attr-defined]
        elif r.entity_type == "campaign" and r.campaign_id:
            target_id = r.campaign_id
            obj = cmp_map.get(target_id)
            if obj:
                present = True
                label = obj.name  # type: ignore[attr-defined]
        elif r.entity_type == "vulnerability" and r.vulnerability_id:
            target_id = r.vulnerability_id
            obj = v_map.get(target_id)
            if obj:
                present = True
                label = obj.cve_id  # type: ignore[attr-defined]
        elif r.entity_type == "ioc" and r.ioc_id:
            target_id = r.ioc_id
            obj = ioc_map.get(target_id)
            if obj:
                present = True
                defanged = obj.defanged_value  # type: ignore[attr-defined]
                label = defanged
        elif r.entity_type == "intel_item" and r.intelligence_item_id:
            target_id = r.intelligence_item_id
            obj = it_map.get(target_id)
            if obj:
                present = True
                label = obj.title[:160]  # type: ignore[attr-defined]
        elif r.entity_type == "certin_advisory" and r.certin_advisory_id:
            target_id = r.certin_advisory_id
            obj = adv_map.get(target_id)
            if obj:
                present = True
                label = obj.advisory_id  # type: ignore[attr-defined]
        elif r.entity_type == "hunt_case" and r.hunt_case_id:
            target_id = r.hunt_case_id
            obj = hc_map.get(target_id)
            if obj:
                present = True
                label = obj.case_code  # type: ignore[attr-defined]
        out.append(
            MitreMappingResponse(
                id=str(r.id),
                organization_id=str(r.organization_id) if r.organization_id else None,
                is_shared=r.organization_id is None,
                technique_id=r.technique_id,
                tactic_id=r.tactic_id,
                entity_type=r.entity_type,
                target_id=str(target_id) if target_id else None,
                target_label=label,
                target_defanged_value=defanged,
                source_record_present=present,
                source_name=r.source_name,
                source_reference_url=r.source_reference_url,
                evidence_summary=r.evidence_summary,
                confidence=int(r.confidence),
                epistemic_label=r.epistemic_label,
                observed_at=r.observed_at.isoformat() if r.observed_at else None,
                created_at=r.created_at.isoformat(),
            )
        )
    return out


@router.post("/catalog/seed", response_model=SeedCatalogResponse)
def post_seed_catalog(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SeedCatalogResponse:
    """Admin-only idempotent seed of the 15 v20.1 Enterprise tactics + curated starter subset."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    tc, te, techc, teche = seed_starter_catalog(db)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="mitre.catalog_seeded",
        target_type="mitre_catalog",
        target_id=ATTACK_VERSION,
        details={
            "tactics_created": tc,
            "techniques_created": techc,
            "catalog_scope": CATALOG_SCOPE_STARTER,
        },
    )
    db.commit()
    return SeedCatalogResponse(
        tactics_created=tc,
        tactics_existing=te,
        techniques_created=techc,
        techniques_existing=teche,
        attack_version=ATTACK_VERSION,
        catalog_scope=CATALOG_SCOPE_STARTER,
    )


@router.post("/catalog/import", response_model=StixImportResponse)
def post_import_stix(
    payload: StixImportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> StixImportResponse:
    """Admin-only offline STIX 2.1 ATT&CK JSON bundle importer (zero live downloads)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rep = import_stix_bundle_detailed(
        db,
        bundle=payload.bundle,
        domain=payload.domain,
        attack_version=payload.attack_version,
        org_id=None,
        dry_run=payload.dry_run,
    )
    if not payload.dry_run:
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="mitre.catalog_imported",
            target_type="mitre_catalog",
            target_id=payload.attack_version,
            details={
                "domain": payload.domain,
                "tactics_upserted": rep.tactics_upserted,
                "techniques_upserted": rep.techniques_upserted,
                "subtechniques_upserted": rep.subtechniques_upserted,
                "skipped_objects": rep.skipped_objects,
                "duplicate_objects": rep.duplicate_objects,
                "older_version_skipped": rep.older_version_skipped,
                "relationships_valid": rep.relationships_valid,
            },
        )
        db.commit()
    return StixImportResponse(
        tactics_upserted=rep.tactics_upserted,
        techniques_upserted=rep.techniques_upserted,
        subtechniques_upserted=rep.subtechniques_upserted,
        skipped_objects=rep.skipped_objects,
        attack_version=rep.attack_version,
        dry_run=rep.dry_run,
        tactics_created=rep.tactics_created,
        tactics_updated=rep.tactics_updated,
        techniques_created=rep.techniques_created,
        techniques_updated=rep.techniques_updated,
        subtechniques_created=rep.subtechniques_created,
        subtechniques_updated=rep.subtechniques_updated,
        duplicate_objects=rep.duplicate_objects,
        older_version_skipped=rep.older_version_skipped,
        unchanged_objects=rep.unchanged_objects,
        revoked_count=rep.revoked_count,
        deprecated_count=rep.deprecated_count,
        relationships_valid=rep.relationships_valid,
        relationships_missing_target=rep.relationships_missing_target,
        duplicate_relationships=rep.duplicate_relationships,
        supported_object_counts=rep.supported_object_counts,
        unsupported_object_counts=rep.unsupported_object_counts,
        failed_objects=rep.failed_objects,
    )


@router.get("/matrix", response_model=MitreMatrixResponse)
def get_mitre_matrix(
    domain: MitreDomain = Query(default="enterprise"),  # noqa: B008
    platform: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=160),
    include_subtechniques: bool = Query(default=True),
    include_deprecated: bool = Query(default=False),
    mapped_only: bool = Query(default=False),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> MitreMatrixResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    tactics = list(
        db.execute(
            select(MitreTactic)
            .where(MitreTactic.domain == domain)
            .where(
                or_(MitreTactic.organization_id.is_(None), MitreTactic.organization_id == org_id)
            )
            .order_by(MitreTactic.display_order.asc())
        )
        .scalars()
        .all()
    )
    techniques = list(
        db.execute(
            select(MitreTechnique)
            .where(MitreTechnique.domain == domain)
            .where(
                or_(
                    MitreTechnique.organization_id.is_(None),
                    MitreTechnique.organization_id == org_id,
                )
            )
            .order_by(MitreTechnique.technique_id.asc())
        )
        .scalars()
        .all()
    )
    mappings = list(
        db.execute(
            select(MitreMapping).where(
                or_(
                    MitreMapping.organization_id.is_(None),
                    MitreMapping.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    explicit_counts = Counter(m.technique_id.upper() for m in mappings)
    array_counts = collect_entity_array_counts(db, org_id)

    plat_set: set[str] = set()
    sources_used: set[str] = set()
    for t in techniques:
        sources_used.add(t.catalog_source)
        for p in t.platforms or []:
            plat_set.add(str(p))

    q = search.strip().lower() if search else None
    plat_q = platform.strip().lower() if platform else None
    filtered_techs: list[MitreTechnique] = []
    mapped_distinct: set[str] = set()

    for t in techniques:
        tid = t.technique_id.upper()
        exp_c = explicit_counts.get(tid, 0)
        arr_c = array_counts.get(tid, 0)
        total_c = exp_c + arr_c
        if total_c > 0:
            mapped_distinct.add(tid)
        if not include_subtechniques and t.is_subtechnique:
            continue
        if not include_deprecated and (t.is_deprecated or t.is_revoked):
            continue
        if plat_q and plat_q not in {str(p).lower() for p in (t.platforms or [])}:
            continue
        if q and q not in f"{t.technique_id} {t.name} {t.description or ''}".lower():
            continue
        if mapped_only and total_c == 0:
            continue
        filtered_techs.append(t)

    cols: list[MatrixTacticColumn] = []
    for tac in tactics:
        items = [
            MatrixTechniqueItem(
                technique_id=t.technique_id,
                parent_technique_id=t.parent_technique_id,
                is_subtechnique=bool(t.is_subtechnique),
                name=t.name,
                platforms=list(t.platforms or []),
                is_deprecated=bool(t.is_deprecated),
                is_revoked=bool(t.is_revoked),
                catalog_source=t.catalog_source,
                explicit_mapping_count=explicit_counts.get(t.technique_id.upper(), 0),
                entity_array_count=array_counts.get(t.technique_id.upper(), 0),
                total_coverage_count=(
                    explicit_counts.get(t.technique_id.upper(), 0)
                    + array_counts.get(t.technique_id.upper(), 0)
                ),
            )
            for t in filtered_techs
            if tac.tactic_id in (t.tactic_ids or [])
        ]
        cols.append(
            MatrixTacticColumn(
                tactic_id=tac.tactic_id,
                name=tac.name,
                short_name=tac.short_name,
                description=tac.description,
                display_order=int(tac.display_order),
                techniques=items,
            )
        )

    scope = "stix_import" if "stix_import" in sources_used else CATALOG_SCOPE_STARTER
    note = (
        f"Imported local STIX 2.1 bundle ({len(techniques)} techniques/sub-techniques loaded)."
        if scope == "stix_import"
        else STARTER_SCOPE_NOTE
    )
    return MitreMatrixResponse(
        domain=domain,
        attack_version=ATTACK_VERSION,
        catalog_scope=scope,
        scope_note=note,
        tactics=cols,
        total_techniques=len(techniques),
        total_mapped_techniques=len(mapped_distinct),
        platforms_available=sorted(plat_set),
    )


@router.get("/techniques/{technique_id}", response_model=TechniqueDetailResponse)
def get_technique_detail(
    technique_id: str,
    domain: MitreDomain = Query(default="enterprise"),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TechniqueDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id
    tid = technique_id.strip().upper()

    tech = db.execute(
        select(MitreTechnique)
        .where(MitreTechnique.domain == domain)
        .where(MitreTechnique.technique_id == tid)
        .where(
            or_(
                MitreTechnique.organization_id.is_(None),
                MitreTechnique.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if tech is None:
        raise HTTPException(status_code=404, detail="MITRE ATT&CK technique not found.")

    subs = list(
        db.execute(
            select(MitreTechnique)
            .where(MitreTechnique.domain == domain)
            .where(MitreTechnique.parent_technique_id == tid)
            .where(
                or_(
                    MitreTechnique.organization_id.is_(None),
                    MitreTechnique.organization_id == org_id,
                )
            )
            .order_by(MitreTechnique.technique_id.asc())
        )
        .scalars()
        .all()
    )
    mappings = list(
        db.execute(
            select(MitreMapping)
            .where(MitreMapping.technique_id == tid)
            .where(
                or_(
                    MitreMapping.organization_id.is_(None),
                    MitreMapping.organization_id == org_id,
                )
            )
            .order_by(MitreMapping.created_at.desc())
        )
        .scalars()
        .all()
    )
    resolved_mappings = _resolve_mapping_targets(db, org_id, mappings)

    array_refs: list[EntityArrayRefItem] = []
    for etype, model, label_attr, src_label in (
        ("threat_actor", ThreatActor, "name", "THREATNEX M24"),
        ("malware", MalwareFamily, "name", "THREATNEX M25"),
        ("campaign", Campaign, "name", "THREATNEX M26"),
        ("intel_item", IntelligenceItem, "title", "THREATNEX M16"),
    ):
        rows = list(
            db.execute(
                select(model).where(
                    or_(model.organization_id.is_(None), model.organization_id == org_id)
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            if tid in {str(x).upper() for x in (getattr(row, "mitre_techniques", None) or [])}:
                array_refs.append(
                    EntityArrayRefItem(
                        entity_type=etype,
                        entity_id=str(row.id),
                        label=str(getattr(row, label_attr))[:160],
                        source_name=src_label,
                    )
                )

    return TechniqueDetailResponse(
        technique_id=tech.technique_id,
        parent_technique_id=tech.parent_technique_id,
        is_subtechnique=bool(tech.is_subtechnique),
        domain=tech.domain,
        name=tech.name,
        tactic_ids=list(tech.tactic_ids or []),
        platforms=list(tech.platforms or []),
        description=tech.description,
        detection_guidance=tech.detection_guidance,
        is_deprecated=bool(tech.is_deprecated),
        is_revoked=bool(tech.is_revoked),
        attack_version=tech.attack_version,
        catalog_source=tech.catalog_source,
        reference_url=tech.reference_url,
        subtechniques=[
            MatrixTechniqueItem(
                technique_id=s.technique_id,
                parent_technique_id=s.parent_technique_id,
                is_subtechnique=True,
                name=s.name,
                platforms=list(s.platforms or []),
                is_deprecated=bool(s.is_deprecated),
                is_revoked=bool(s.is_revoked),
                catalog_source=s.catalog_source,
                explicit_mapping_count=0,
                entity_array_count=0,
                total_coverage_count=0,
            )
            for s in subs
        ],
        mappings=resolved_mappings,
        entity_array_refs=array_refs,
    )


@router.post("/mappings", response_model=MitreMappingResponse, status_code=status.HTTP_201_CREATED)
def post_mapping(
    payload: CreateMitreMappingRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> MitreMappingResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_mitre_mapping(
        db,
        payload=payload,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )
    return _resolve_mapping_targets(db, user.organization_id, [row])[0]


@router.delete("/mappings/{mapping_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_mapping(
    mapping_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(MitreMapping)
        .where(MitreMapping.id == mapping_id)
        .where(
            or_(
                MitreMapping.organization_id.is_(None),
                MitreMapping.organization_id == user.organization_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Mapping not found.")
    if row.organization_id is None and user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required for shared mappings.")
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="mitre.mapping_deleted",
        target_type="mitre_mapping",
        target_id=str(mapping_id),
        details={"technique_id": row.technique_id},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
