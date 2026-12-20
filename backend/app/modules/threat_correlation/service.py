from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CampaignLink,
    CertInAdvisory,
    EntityCorrelation,
    EntityCorrelationRun,
    HuntCase,
    HuntEdge,
    HuntNode,
    IntelligenceItem,
    MalwareFamily,
    MalwareReference,
    MitreMapping,
    MitreTechnique,
    ThreatActor,
    ThreatActorEvidence,
    Vulnerability,
    VulnerabilityLink,
)
from app.modules.hunting.pivots import append_timeline_event
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.threat_correlation.engine import (
    DETECTOR_VERSION,
    DIRECT_RELATION_TYPES,
    DirectEvidenceSpec,
    EntityFeatureSet,
    EntityNode,
    canonicalize_pair,
    compute_correlations,
    defang_value,
    make_entity_key,
    resolve_pair_org_id,
)
from app.modules.threat_correlation.schemas import (
    ManualCorrelationRequest,
    RunScope,
)
from app.modules.users.audit import record_audit_event

_MAX_REF_URL_LEN = 2000


def _clean_optional_url(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    try:
        return validate_outbound_url(raw.strip(), resolve_dns=False).url
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid reference_url: {exc}",
        ) from None


def _iso_or_none(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _collect_inputs(
    db: Session,
    *,
    actor_org_id: UUID,
    scope: RunScope,
) -> tuple[list[DirectEvidenceSpec], list[EntityFeatureSet], int]:
    """Load visible M12-M28 records & explicit links into pure engine inputs."""

    def _hybrid_filter(model: Any) -> Any:
        if scope == "all":
            return or_(model.organization_id.is_(None), model.organization_id == actor_org_id)
        return or_(model.organization_id.is_(None), model.organization_id == actor_org_id)

    iocs = list(db.execute(select(IOC).where(IOC.organization_id == actor_org_id)).scalars().all())
    actors = list(
        db.execute(select(ThreatActor).where(_hybrid_filter(ThreatActor))).scalars().all()
    )
    malware_rows = list(
        db.execute(select(MalwareFamily).where(_hybrid_filter(MalwareFamily))).scalars().all()
    )
    campaigns = list(db.execute(select(Campaign).where(_hybrid_filter(Campaign))).scalars().all())
    vulns = list(
        db.execute(select(Vulnerability).where(_hybrid_filter(Vulnerability))).scalars().all()
    )
    certin_rows = list(
        db.execute(select(CertInAdvisory).where(_hybrid_filter(CertInAdvisory))).scalars().all()
    )
    intel_items = list(
        db.execute(select(IntelligenceItem).where(_hybrid_filter(IntelligenceItem))).scalars().all()
    )
    mitre_techs = list(
        db.execute(select(MitreTechnique).where(_hybrid_filter(MitreTechnique))).scalars().all()
    )

    nodes_by_key: dict[str, EntityNode] = {}
    features_by_key: dict[str, EntityFeatureSet] = {}

    def _reg(node: EntityNode) -> EntityFeatureSet:
        nodes_by_key.setdefault(node.entity_key, node)
        if node.entity_key not in features_by_key:
            features_by_key[node.entity_key] = EntityFeatureSet(node=node)
        return features_by_key[node.entity_key]

    ioc_by_id: dict[UUID, EntityNode] = {}
    for row in iocs:
        n = EntityNode(
            entity_type="ioc",
            entity_key=make_entity_key("ioc", row.id),
            entity_id=row.id,
            label=row.defanged_value,
            organization_id=row.organization_id,
        )
        ioc_by_id[row.id] = n
        _reg(n)

    actor_by_id: dict[UUID, EntityNode] = {}
    for row in actors:
        n = EntityNode(
            entity_type="threat_actor",
            entity_key=make_entity_key("threat_actor", row.id),
            entity_id=row.id,
            label=row.name,
            organization_id=row.organization_id,
        )
        actor_by_id[row.id] = n
        fs = _reg(n)
        for tid in row.mitre_techniques or []:
            fs.mitre_ids.add(str(tid).strip().upper())

    malware_by_id: dict[UUID, EntityNode] = {}
    for row in malware_rows:
        n = EntityNode(
            entity_type="malware",
            entity_key=make_entity_key("malware", row.id),
            entity_id=row.id,
            label=row.name,
            organization_id=row.organization_id,
        )
        malware_by_id[row.id] = n
        fs = _reg(n)
        for tid in row.mitre_techniques or []:
            fs.mitre_ids.add(str(tid).strip().upper())

    campaign_by_id: dict[UUID, EntityNode] = {}
    for row in campaigns:
        n = EntityNode(
            entity_type="campaign",
            entity_key=make_entity_key("campaign", row.id),
            entity_id=row.id,
            label=row.name,
            organization_id=row.organization_id,
        )
        campaign_by_id[row.id] = n
        fs = _reg(n)
        for cve in row.cve_ids or []:
            fs.cve_ids.add(str(cve).strip().upper())
        for tid in row.mitre_techniques or []:
            fs.mitre_ids.add(str(tid).strip().upper())

    vuln_by_id: dict[UUID, EntityNode] = {}
    for row in vulns:
        n = EntityNode(
            entity_type="vulnerability",
            entity_key=make_entity_key("vulnerability", row.id),
            entity_id=row.id,
            label=row.cve_id,
            organization_id=row.organization_id,
        )
        vuln_by_id[row.id] = n
        fs = _reg(n)
        fs.cve_ids.add(row.cve_id.strip().upper())

    certin_by_id: dict[UUID, EntityNode] = {}
    for row in certin_rows:
        n = EntityNode(
            entity_type="certin_advisory",
            entity_key=make_entity_key("certin_advisory", row.id),
            entity_id=row.id,
            label=f"{row.advisory_id}: {row.title[:100]}",
            organization_id=row.organization_id,
        )
        certin_by_id[row.id] = n
        fs = _reg(n)
        for cve in row.cve_ids or []:
            fs.cve_ids.add(str(cve).strip().upper())

    intel_by_id: dict[UUID, EntityNode] = {}
    for row in intel_items:
        n = EntityNode(
            entity_type="intel_item",
            entity_key=make_entity_key("intel_item", row.id),
            entity_id=row.id,
            label=row.title[:140],
            organization_id=row.organization_id,
        )
        intel_by_id[row.id] = n
        fs = _reg(n)
        for cve in row.cve_ids or []:
            fs.cve_ids.add(str(cve).strip().upper())
        for tid in row.mitre_techniques or []:
            fs.mitre_ids.add(str(tid).strip().upper())
        extracted = row.extracted_iocs or {}
        if isinstance(extracted, dict):
            for vals in extracted.values():
                if isinstance(vals, list):
                    for raw_ioc in vals:
                        s = str(raw_ioc).strip()
                        if s:
                            key = s.lower()
                            fs.ioc_keys.add(key)
                            fs.ioc_labels[key] = defang_value(s)

    tech_by_id: dict[str, EntityNode] = {}
    for row in mitre_techs:
        tid = row.technique_id.strip().upper()
        n = EntityNode(
            entity_type="mitre_technique",
            entity_key=make_entity_key("mitre_technique", tid),
            entity_id=None,
            label=f"{tid} — {row.name}",
            organization_id=row.organization_id,
        )
        tech_by_id.setdefault(tid, n)

    def _tech_node(tid_raw: str) -> EntityNode:
        tid = tid_raw.strip().upper()
        existing = tech_by_id.get(tid)
        if existing is not None:
            return existing
        n = EntityNode(
            entity_type="mitre_technique",
            entity_key=make_entity_key("mitre_technique", tid),
            entity_id=None,
            label=tid,
            organization_id=None,
        )
        tech_by_id[tid] = n
        return n

    direct_specs: list[DirectEvidenceSpec] = []

    def _add_direct(
        left: EntityNode | None,
        right: EntityNode | None,
        *,
        source_table: str,
        record_id: UUID,
        source_name: str,
        reference_url: str | None,
        observed_at: datetime | None,
        epistemic_label: str,
        summary: str,
        confidence: int,
    ) -> None:
        if left is None or right is None or left.entity_key == right.entity_key:
            return
        score = 0.85 + (min(max(confidence, 0), 100) / 100.0) * 0.10
        direct_specs.append(
            DirectEvidenceSpec(
                left=left,
                right=right,
                source_table=source_table,
                record_id=str(record_id),
                source_name=source_name,
                reference_url=reference_url,
                observed_at=_iso_or_none(observed_at),
                epistemic_label=epistemic_label,
                summary=summary,
                score=score,
            )
        )
        # Propagate bucket features so indirect overlaps connect cleanly
        lfs = _reg(left)
        rfs = _reg(right)
        for a, b in ((lfs, rfs), (rfs, lfs)):
            if b.node.entity_type == "ioc":
                a.ioc_keys.add(b.node.entity_key)
                a.ioc_labels[b.node.entity_key] = b.node.label
            elif b.node.entity_type == "intel_item":
                a.intel_keys.add(b.node.entity_key)
            elif b.node.entity_type == "certin_advisory":
                a.certin_keys.add(b.node.entity_key)
            elif b.node.entity_type == "vulnerability":
                a.cve_ids.add(b.node.label.upper())

    # M24 threat_actor_evidence
    for ev in (
        db.execute(select(ThreatActorEvidence).where(_hybrid_filter(ThreatActorEvidence)))
        .scalars()
        .all()
    ):
        left = actor_by_id.get(ev.actor_id)
        right = (
            ioc_by_id.get(ev.ioc_id)
            if ev.ioc_id
            else (
                intel_by_id.get(ev.intelligence_item_id)
                if ev.intelligence_item_id
                else certin_by_id.get(ev.certin_advisory_id)
                if ev.certin_advisory_id
                else None
            )
        )
        _add_direct(
            left,
            right,
            source_table="threat_actor_evidence",
            record_id=ev.id,
            source_name=ev.source_name,
            reference_url=ev.source_reference_url,
            observed_at=ev.observed_at,
            epistemic_label=ev.epistemic_label,
            summary=ev.summary,
            confidence=ev.confidence,
        )

    # M25 malware_references
    for ref in (
        db.execute(select(MalwareReference).where(_hybrid_filter(MalwareReference))).scalars().all()
    ):
        left = malware_by_id.get(ref.malware_id)
        right = (
            ioc_by_id.get(ref.ioc_id)
            if ref.ioc_id
            else (
                actor_by_id.get(ref.threat_actor_id)
                if ref.threat_actor_id
                else intel_by_id.get(ref.intelligence_item_id)
                if ref.intelligence_item_id
                else certin_by_id.get(ref.certin_advisory_id)
                if ref.certin_advisory_id
                else None
            )
        )
        _add_direct(
            left,
            right,
            source_table="malware_references",
            record_id=ref.id,
            source_name=ref.source_name,
            reference_url=ref.source_reference_url,
            observed_at=ref.observed_at,
            epistemic_label=ref.epistemic_label,
            summary=ref.summary,
            confidence=ref.confidence,
        )

    # M26 campaign_links
    for cl in db.execute(select(CampaignLink).where(_hybrid_filter(CampaignLink))).scalars().all():
        left = campaign_by_id.get(cl.campaign_id)
        right = (
            actor_by_id.get(cl.threat_actor_id)
            if cl.threat_actor_id
            else (
                malware_by_id.get(cl.malware_id)
                if cl.malware_id
                else ioc_by_id.get(cl.ioc_id)
                if cl.ioc_id
                else intel_by_id.get(cl.intelligence_item_id)
                if cl.intelligence_item_id
                else certin_by_id.get(cl.certin_advisory_id)
                if cl.certin_advisory_id
                else None
            )
        )
        _add_direct(
            left,
            right,
            source_table="campaign_links",
            record_id=cl.id,
            source_name=cl.source_name,
            reference_url=cl.source_reference_url,
            observed_at=cl.event_at,
            epistemic_label=cl.epistemic_label,
            summary=cl.summary,
            confidence=cl.confidence,
        )

    # M27 vulnerability_links
    for vl in (
        db.execute(select(VulnerabilityLink).where(_hybrid_filter(VulnerabilityLink)))
        .scalars()
        .all()
    ):
        left = vuln_by_id.get(vl.vulnerability_id)
        right = (
            certin_by_id.get(vl.certin_advisory_id)
            if vl.certin_advisory_id
            else (
                intel_by_id.get(vl.intelligence_item_id)
                if vl.intelligence_item_id
                else campaign_by_id.get(vl.campaign_id)
                if vl.campaign_id
                else actor_by_id.get(vl.threat_actor_id)
                if vl.threat_actor_id
                else malware_by_id.get(vl.malware_id)
                if vl.malware_id
                else ioc_by_id.get(vl.ioc_id)
                if vl.ioc_id
                else None
            )
        )
        _add_direct(
            left,
            right,
            source_table="vulnerability_links",
            record_id=vl.id,
            source_name=vl.source_name,
            reference_url=vl.source_reference_url,
            observed_at=vl.observed_at,
            epistemic_label=vl.epistemic_label,
            summary=vl.summary,
            confidence=vl.confidence,
        )

    # M28 mitre_mappings
    for mm in db.execute(select(MitreMapping).where(_hybrid_filter(MitreMapping))).scalars().all():
        left = _tech_node(mm.technique_id)
        right: EntityNode | None = None
        if mm.threat_actor_id:
            right = actor_by_id.get(mm.threat_actor_id)
        elif mm.malware_id:
            right = malware_by_id.get(mm.malware_id)
        elif mm.campaign_id:
            right = campaign_by_id.get(mm.campaign_id)
        elif mm.vulnerability_id:
            right = vuln_by_id.get(mm.vulnerability_id)
        elif mm.ioc_id:
            right = ioc_by_id.get(mm.ioc_id)
        elif mm.intelligence_item_id:
            right = intel_by_id.get(mm.intelligence_item_id)
        elif mm.certin_advisory_id:
            right = certin_by_id.get(mm.certin_advisory_id)
        if right is not None:
            _reg(right).mitre_ids.add(mm.technique_id.strip().upper())
            _add_direct(
                left,
                right,
                source_table="mitre_mappings",
                record_id=mm.id,
                source_name=mm.source_name,
                reference_url=mm.source_reference_url,
                observed_at=mm.observed_at,
                epistemic_label=mm.epistemic_label,
                summary=mm.evidence_summary,
                confidence=mm.confidence,
            )

    return direct_specs, list(features_by_key.values()), len(nodes_by_key)


def run_cross_entity_correlation(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    scope: RunScope,
) -> EntityCorrelationRun:
    if scope == "all" and actor_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins can run shared/all-scope correlation.",
        )

    started = datetime.now(UTC)
    t0 = time.monotonic()
    run_org_id = None if scope == "all" else actor_org_id
    try:
        direct_specs, features, entities_scanned = _collect_inputs(
            db, actor_org_id=actor_org_id, scope=scope
        )
        candidates = compute_correlations(direct_specs=direct_specs, features=features)

        links_created = 0
        links_updated = 0
        direct_found = 0
        derived_found = 0

        existing_rows = list(
            db.execute(
                select(EntityCorrelation).where(
                    or_(
                        EntityCorrelation.organization_id.is_(None),
                        EntityCorrelation.organization_id == actor_org_id,
                    )
                )
            )
            .scalars()
            .all()
        )
        existing_map: dict[tuple[UUID | None, str, str], EntityCorrelation] = {
            (r.organization_id, r.left_entity_key, r.right_entity_key): r for r in existing_rows
        }

        for cand in candidates:
            owner_org = cand.organization_id
            # Analysts can only write org-private correlations
            if owner_org is None and scope != "all":
                owner_org = actor_org_id
            if owner_org is None and (
                cand.left.entity_type == "ioc" or cand.right.entity_type == "ioc"
            ):
                owner_org = actor_org_id

            if cand.relation_type in DIRECT_RELATION_TYPES:
                direct_found += 1
            else:
                derived_found += 1

            key = (owner_org, cand.left.entity_key, cand.right.entity_key)
            cur = existing_map.get(key)
            if cur is None:
                row = EntityCorrelation(
                    organization_id=owner_org,
                    left_entity_type=cand.left.entity_type,
                    right_entity_type=cand.right.entity_type,
                    left_entity_key=cand.left.entity_key,
                    right_entity_key=cand.right.entity_key,
                    left_entity_id=cand.left.entity_id,
                    right_entity_id=cand.right.entity_id,
                    left_label_snapshot=cand.left.label,
                    right_label_snapshot=cand.right.label,
                    relation_type=cand.relation_type,
                    correlation_score=cand.correlation_score,
                    match_reasons=cand.match_reasons,
                    provenance_refs=cand.provenance_refs,
                    review_status="auto_detected",
                    epistemic_label=cand.epistemic_label,
                    detector_version=DETECTOR_VERSION,
                    created_by_user_id=actor_user_id,
                )
                db.add(row)
                existing_map[key] = row
                links_created += 1
            else:
                # Preserve analyst_linked, confirmed/dismissed review state & epistemic upgrade
                if cur.relation_type != "analyst_linked":
                    cur.relation_type = cand.relation_type
                cur.left_label_snapshot = cand.left.label
                cur.right_label_snapshot = cand.right.label
                cur.correlation_score = cand.correlation_score
                cur.match_reasons = cand.match_reasons
                if cand.provenance_refs:
                    cur.provenance_refs = cand.provenance_refs
                cur.detector_version = DETECTOR_VERSION
                if cur.review_status == "auto_detected":
                    cur.epistemic_label = cand.epistemic_label
                links_updated += 1

        duration_ms = int((time.monotonic() - t0) * 1000)
        run = EntityCorrelationRun(
            organization_id=run_org_id,
            triggered_by_user_id=actor_user_id,
            scope=scope,
            status="ok",
            entities_scanned=entities_scanned,
            links_created=links_created,
            links_updated=links_updated,
            direct_links_found=direct_found,
            derived_links_found=derived_found,
            duration_ms=duration_ms,
            started_at=started,
            finished_at=datetime.now(UTC),
        )
        db.add(run)
        db.flush()
        record_audit_event(
            db,
            organization_id=actor_org_id,
            actor_user_id=actor_user_id,
            action="threat_correlation.run_completed",
            target_type="entity_correlation_run",
            target_id=str(run.id),
            details={
                "scope": scope,
                "entities_scanned": entities_scanned,
                "links_created": links_created,
                "links_updated": links_updated,
                "direct_links_found": direct_found,
                "derived_links_found": derived_found,
                "duration_ms": duration_ms,
            },
        )
        db.commit()
        return run
    except HTTPException:
        raise
    except Exception as exc:
        db.rollback()
        duration_ms = int((time.monotonic() - t0) * 1000)
        err_run = EntityCorrelationRun(
            organization_id=run_org_id,
            triggered_by_user_id=actor_user_id,
            scope=scope,
            status="error",
            duration_ms=duration_ms,
            error_message=str(exc)[:400],
            started_at=started,
            finished_at=datetime.now(UTC),
        )
        db.add(err_run)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Cross-entity correlation run failed.",
        ) from None


def _resolve_entity_target(
    db: Session,
    *,
    entity_type: str,
    target: str,
    actor_org_id: UUID,
) -> EntityNode:
    if entity_type == "mitre_technique":
        tid = target.strip().upper()
        tech = (
            db.execute(
                select(MitreTechnique)
                .where(MitreTechnique.technique_id == tid)
                .where(
                    or_(
                        MitreTechnique.organization_id.is_(None),
                        MitreTechnique.organization_id == actor_org_id,
                    )
                )
            )
            .scalars()
            .first()
        )
        label = f"{tid} — {tech.name}" if tech else tid
        return EntityNode(
            entity_type="mitre_technique",
            entity_key=make_entity_key("mitre_technique", tid),
            entity_id=None,
            label=label,
            organization_id=tech.organization_id if tech else None,
        )

    try:
        uid = UUID(target.strip())
    except ValueError:
        raise HTTPException(
            status_code=422, detail=f"Invalid UUID target for {entity_type}."
        ) from None

    model_map: dict[str, tuple[Any, bool, str]] = {
        "ioc": (IOC, False, "defanged_value"),
        "threat_actor": (ThreatActor, True, "name"),
        "malware": (MalwareFamily, True, "name"),
        "campaign": (Campaign, True, "name"),
        "vulnerability": (Vulnerability, True, "cve_id"),
        "certin_advisory": (CertInAdvisory, True, "advisory_id"),
        "intel_item": (IntelligenceItem, True, "title"),
    }
    model_cls, hybrid, label_attr = model_map[entity_type]
    q = select(model_cls).where(model_cls.id == uid)
    if hybrid:
        q = q.where(
            or_(
                model_cls.organization_id.is_(None),
                model_cls.organization_id == actor_org_id,
            )
        )
    else:
        q = q.where(model_cls.organization_id == actor_org_id)
    row = db.execute(q).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"{entity_type} target not found.")
    raw_label = str(getattr(row, label_attr))[:160]
    if entity_type == "ioc":
        raw_label = defang_value(raw_label)
    return EntityNode(
        entity_type=entity_type,
        entity_key=make_entity_key(entity_type, row.id),
        entity_id=row.id,
        label=raw_label,
        organization_id=row.organization_id,
    )


def create_manual_correlation(
    db: Session,
    *,
    payload: ManualCorrelationRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
) -> EntityCorrelation:
    cleaned_url = _clean_optional_url(payload.reference_url)
    left_raw = _resolve_entity_target(
        db,
        entity_type=payload.left_entity_type,
        target=payload.left_target,
        actor_org_id=actor_org_id,
    )
    right_raw = _resolve_entity_target(
        db,
        entity_type=payload.right_entity_type,
        target=payload.right_target,
        actor_org_id=actor_org_id,
    )
    if left_raw.entity_key == right_raw.entity_key:
        raise HTTPException(status_code=422, detail="Cannot link an entity to itself.")

    a, b = canonicalize_pair(left_raw, right_raw)
    pair_org, allowed = resolve_pair_org_id(a, b, fallback_org_id=actor_org_id)
    if not allowed:
        raise HTTPException(status_code=403, detail="Cross-organization linking is forbidden.")

    # Force org-private whenever non-admin, not requesting shared, or either side is private/IOC
    if pair_org is not None or actor_role != "admin" or not payload.is_shared:
        owner_org_id: UUID | None = actor_org_id
    else:
        owner_org_id = None

    existing = db.execute(
        select(EntityCorrelation)
        .where(
            EntityCorrelation.organization_id.is_(None)
            if owner_org_id is None
            else EntityCorrelation.organization_id == owner_org_id
        )
        .where(EntityCorrelation.left_entity_key == a.entity_key)
        .where(EntityCorrelation.right_entity_key == b.entity_key)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Correlation link already exists for this entity pair.",
        )

    prov = {
        "source_table": "manual_analyst_link",
        "record_id": None,
        "source_name": payload.source_name,
        "reference_url": cleaned_url,
        "observed_at": datetime.now(UTC).isoformat(),
        "epistemic_label": payload.epistemic_label,
    }
    row = EntityCorrelation(
        organization_id=owner_org_id,
        left_entity_type=a.entity_type,
        right_entity_type=b.entity_type,
        left_entity_key=a.entity_key,
        right_entity_key=b.entity_key,
        left_entity_id=a.entity_id,
        right_entity_id=b.entity_id,
        left_label_snapshot=a.label,
        right_label_snapshot=b.label,
        relation_type="analyst_linked",
        correlation_score=round(payload.correlation_score, 2),
        match_reasons={
            "direct_sources": [f"manual: {payload.source_name}"],
            "shared_iocs_defanged": [],
            "shared_cves": [],
            "shared_mitre_ids": [],
            "shared_intel_ids": [],
            "shared_certin_ids": [],
            "overlap_count": 1,
            "limitations": None,
            "summary": payload.summary,
        },
        provenance_refs=[prov],
        review_status="confirmed",
        epistemic_label=payload.epistemic_label,
        detector_version=DETECTOR_VERSION,
        created_by_user_id=actor_user_id,
        reviewed_by_user_id=actor_user_id,
        reviewed_at=datetime.now(UTC),
    )
    db.add(row)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_correlation.manual_linked",
        target_type="entity_correlation",
        target_id=str(row.id),
        details={
            "left_entity_key": a.entity_key,
            "right_entity_key": b.entity_key,
            "is_shared": owner_org_id is None,
        },
    )
    db.commit()
    return row


def review_correlation(
    db: Session,
    *,
    correlation_id: UUID,
    review_status: str,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
) -> EntityCorrelation:
    row = db.execute(
        select(EntityCorrelation)
        .where(EntityCorrelation.id == correlation_id)
        .where(
            or_(
                EntityCorrelation.organization_id.is_(None),
                EntityCorrelation.organization_id == actor_org_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Correlation link not found.")
    if row.organization_id is None and actor_role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Only admins can review shared global correlation links.",
        )

    row.review_status = review_status
    if review_status == "confirmed" and row.epistemic_label == "hypothesis":
        row.epistemic_label = "analyst_assessment"
    row.reviewed_by_user_id = actor_user_id
    row.reviewed_at = datetime.now(UTC)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_correlation.reviewed",
        target_type="entity_correlation",
        target_id=str(row.id),
        details={"review_status": review_status, "epistemic_label": row.epistemic_label},
    )
    db.commit()
    return row


def _next_hunt_case_code(db: Session, org_id: UUID) -> str:
    year = datetime.now(UTC).year
    cnt = int(
        db.execute(
            select(func.count(HuntCase.id)).where(HuntCase.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    return f"TNX-HUNT-{year}-{cnt + 1:04d}"


def _build_hunt_node_for_corr(
    *,
    org_id: UUID,
    case_id: UUID,
    actor_user_id: UUID,
    entity_type: str,
    entity_key: str,
    entity_id: UUID | None,
    label: str,
    source_name: str,
    epistemic_label: str,
    pos_x: float,
    pos_y: float,
) -> HuntNode:
    # HuntNode accepts mitre_technique via custom_artifact
    node_type = "custom_artifact" if entity_type == "mitre_technique" else entity_type
    safe_label = defang_value(label)[:240] if entity_type == "ioc" else label[:240]
    defanged = safe_label if entity_type == "ioc" else None
    fk_kwargs: dict[str, UUID] = {}
    if entity_id is not None:
        fk_map = {
            "ioc": "ioc_id",
            "threat_actor": "threat_actor_id",
            "malware": "malware_id",
            "campaign": "campaign_id",
            "vulnerability": "vulnerability_id",
            "certin_advisory": "certin_advisory_id",
            "intel_item": "intelligence_item_id",
        }
        fk_col = fk_map.get(entity_type)
        if fk_col:
            fk_kwargs[fk_col] = entity_id

    return HuntNode(
        id=uuid4(),
        organization_id=org_id,
        case_id=case_id,
        created_by_user_id=actor_user_id,
        node_type=node_type,
        node_key=entity_key,
        label=safe_label,
        defanged_value=defanged,
        node_metadata={"origin": "m29_threat_correlation", "entity_type": entity_type},
        source_name=source_name[:160],
        confidence=70 if epistemic_label != "hypothesis" else 50,
        epistemic_label=epistemic_label,
        position_x=pos_x,
        position_y=pos_y,
        **fk_kwargs,
    )


def escalate_correlation_to_hunt(
    db: Session,
    *,
    correlation_id: UUID,
    actor_org_id: UUID,
    actor_user_id: UUID,
) -> tuple[UUID, str]:
    row = db.execute(
        select(EntityCorrelation)
        .where(EntityCorrelation.id == correlation_id)
        .where(
            or_(
                EntityCorrelation.organization_id.is_(None),
                EntityCorrelation.organization_id == actor_org_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Correlation link not found.")

    is_hyp = row.relation_type not in DIRECT_RELATION_TYPES and row.review_status != "confirmed"
    source_name = "M29 Threat Correlation Engine"
    if row.provenance_refs and isinstance(row.provenance_refs[0], dict):
        first_src = row.provenance_refs[0].get("source_name")
        if first_src:
            source_name = str(first_src)[:160]

    case = HuntCase(
        id=uuid4(),
        organization_id=actor_org_id,
        case_code=_next_hunt_case_code(db, actor_org_id),
        title=f"Hunt: {row.left_label_snapshot[:90]} ↔ {row.right_label_snapshot[:90]}"[:240],
        hypothesis=(
            f"Escalated from M29 correlation ({row.relation_type}, "
            f"score {int(round(row.correlation_score * 100))}%). "
            "Verify evidence before attribution."
        ),
        summary=f"Auto-seeded from entity correlation {row.id}.",
        status="open",
        priority="high" if row.correlation_score >= 0.75 else "medium",
        classification="tlp_amber",
        tags=["m29-correlation", row.relation_type],
        owner_user_id=actor_user_id,
    )
    db.add(case)
    db.flush()

    left_node = _build_hunt_node_for_corr(
        org_id=actor_org_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        entity_type=row.left_entity_type,
        entity_key=row.left_entity_key,
        entity_id=row.left_entity_id,
        label=row.left_label_snapshot,
        source_name=source_name,
        epistemic_label=row.epistemic_label,
        pos_x=220.0,
        pos_y=200.0,
    )
    right_node = _build_hunt_node_for_corr(
        org_id=actor_org_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        entity_type=row.right_entity_type,
        entity_key=row.right_entity_key,
        entity_id=row.right_entity_id,
        label=row.right_label_snapshot,
        source_name=source_name,
        epistemic_label=row.epistemic_label,
        pos_x=560.0,
        pos_y=200.0,
    )
    db.add(left_node)
    db.add(right_node)
    db.flush()

    edge = HuntEdge(
        organization_id=actor_org_id,
        case_id=case.id,
        source_node_id=left_node.id,
        target_node_id=right_node.id,
        created_by_user_id=actor_user_id,
        relation_type="analyst_hypothesis" if is_hyp else "references",
        label=row.relation_type,
        is_hypothesis=is_hyp,
        source_name=source_name,
        confidence=int(round(row.correlation_score * 100)),
        epistemic_label=row.epistemic_label,
    )
    db.add(edge)
    append_timeline_event(
        db,
        org_id=actor_org_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type="case_created",
        title=f"Escalated from M29 ({row.relation_type})",
        details=f"Correlation ID: {row.id} | Hypothesis: {is_hyp}",
        payload={"correlation_id": str(row.id), "relation_type": row.relation_type},
        epistemic_label=row.epistemic_label,
    )
    db.flush()
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_correlation.escalated_to_hunt",
        target_type="hunt_case",
        target_id=str(case.id),
        details={"correlation_id": str(row.id), "case_code": case.case_code},
    )
    db.commit()
    return case.id, case.case_code
