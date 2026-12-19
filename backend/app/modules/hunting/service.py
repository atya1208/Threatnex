from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    HuntEdge,
    HuntEvidence,
    HuntNode,
    HuntTimelineEvent,
    IntelligenceBookmark,
    IntelligenceItem,
    MalwareFamily,
    ThreatActor,
    Vulnerability,
)
from app.modules.hunting.pivots import append_timeline_event
from app.modules.hunting.schemas import (
    HuntCaseCreateRequest,
    HuntCaseUpdateRequest,
    HuntEdgeCreateRequest,
    HuntEvidenceCreateRequest,
    HuntNodeCreateRequest,
    HuntNoteCreateRequest,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.threat_actors.service import normalize_string_list
from app.modules.users.audit import record_audit_event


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


def _parse_optional_uuid(raw: str | None, field_name: str) -> UUID | None:
    if not raw or not raw.strip():
        return None
    try:
        return UUID(raw.strip())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid UUID for {field_name}.",
        ) from None


def _next_case_code(db: Session, org_id: UUID) -> str:
    year = datetime.now(UTC).year
    cnt = int(
        db.execute(
            select(func.count(HuntCase.id)).where(HuntCase.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    return f"TNX-HUNT-{year}-{cnt + 1:04d}"


def _defang_if_indicator(node_type: str, value: str | None) -> str | None:
    if not value or not value.strip():
        return None
    v = value.strip()
    if node_type in ("ioc", "domain", "ip", "url", "email"):
        return v.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
    return v


def _seed_initial_node(
    db: Session,
    *,
    org_id: UUID,
    case: HuntCase,
    actor_user_id: UUID,
    seed_type: str,
    seed_id: UUID | None,
    seed_label: str | None,
) -> None:
    node_key = f"{seed_type}:{seed_id or (seed_label or 'seed')}"
    label = seed_label or f"{seed_type}:{seed_id}"
    defanged: str | None = None
    ref_url: str | None = None
    source_name = "Hunt Seed"
    epistemic = "source_claim"
    fk_kwargs: dict[str, UUID] = {}

    if seed_id is not None:
        if seed_type == "ioc":
            obj = db.execute(
                select(IOC).where(IOC.id == seed_id).where(IOC.organization_id == org_id)
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.defanged_value
                defanged = obj.defanged_value
                source_name = obj.source_name
                ref_url = obj.source_reference_url
                epistemic = obj.epistemic_label
                fk_kwargs["ioc_id"] = obj.id
        elif seed_type == "threat_actor":
            obj = db.execute(
                select(ThreatActor)
                .where(ThreatActor.id == seed_id)
                .where(
                    or_(
                        ThreatActor.organization_id.is_(None), ThreatActor.organization_id == org_id
                    )
                )
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.name
                source_name = "THREATNEX M24"
                epistemic = obj.epistemic_label
                fk_kwargs["threat_actor_id"] = obj.id
        elif seed_type == "malware":
            obj = db.execute(
                select(MalwareFamily)
                .where(MalwareFamily.id == seed_id)
                .where(
                    or_(
                        MalwareFamily.organization_id.is_(None),
                        MalwareFamily.organization_id == org_id,
                    )
                )
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.name
                source_name = "THREATNEX M25"
                epistemic = obj.epistemic_label
                fk_kwargs["malware_id"] = obj.id
        elif seed_type == "campaign":
            obj = db.execute(
                select(Campaign)
                .where(Campaign.id == seed_id)
                .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.name
                source_name = "THREATNEX M26"
                epistemic = obj.epistemic_label
                fk_kwargs["campaign_id"] = obj.id
        elif seed_type == "vulnerability":
            obj = db.execute(
                select(Vulnerability)
                .where(Vulnerability.id == seed_id)
                .where(
                    or_(
                        Vulnerability.organization_id.is_(None),
                        Vulnerability.organization_id == org_id,
                    )
                )
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.cve_id
                source_name = obj.source_name
                ref_url = obj.source_reference_url
                epistemic = obj.epistemic_label
                fk_kwargs["vulnerability_id"] = obj.id
        elif seed_type == "certin_advisory":
            obj = db.execute(
                select(CertInAdvisory)
                .where(CertInAdvisory.id == seed_id)
                .where(
                    or_(
                        CertInAdvisory.organization_id.is_(None),
                        CertInAdvisory.organization_id == org_id,
                    )
                )
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.advisory_id
                source_name = "CERT-In"
                ref_url = obj.original_url
                epistemic = obj.epistemic_label
                fk_kwargs["certin_advisory_id"] = obj.id
        elif seed_type == "intel_item":
            obj = db.execute(
                select(IntelligenceItem)
                .where(IntelligenceItem.id == seed_id)
                .where(
                    or_(
                        IntelligenceItem.organization_id.is_(None),
                        IntelligenceItem.organization_id == org_id,
                    )
                )
            ).scalar_one_or_none()
            if obj is not None:
                label = obj.title[:160]
                source_name = obj.source_name_snapshot
                ref_url = obj.canonical_url
                epistemic = obj.epistemic_label
                fk_kwargs["intelligence_item_id"] = obj.id

    db.add(
        HuntNode(
            organization_id=org_id,
            case_id=case.id,
            created_by_user_id=actor_user_id,
            node_type=seed_type,
            node_key=node_key[:255],
            label=label[:240],
            defanged_value=defanged or _defang_if_indicator(seed_type, seed_label),
            source_name=source_name[:160],
            reference_url=ref_url,
            confidence=60,
            epistemic_label=epistemic,
            **fk_kwargs,
        )
    )


def create_case(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: HuntCaseCreateRequest,
) -> HuntCase:
    title = payload.title.strip()
    if not title:
        raise HTTPException(status_code=422, detail="title must not be blank.")
    case = HuntCase(
        organization_id=org_id,
        case_code=_next_case_code(db, org_id),
        title=title,
        hypothesis=payload.hypothesis.strip() if payload.hypothesis else None,
        summary=payload.summary.strip() if payload.summary else None,
        status="open",
        priority=payload.priority,
        classification=payload.classification,
        tags=normalize_string_list(payload.tags),
        owner_user_id=actor_user_id,
    )
    db.add(case)
    db.flush()

    if payload.seed_entity_type is not None:
        seed_id = _parse_optional_uuid(payload.seed_entity_id, "seed_entity_id")
        _seed_initial_node(
            db,
            org_id=org_id,
            case=case,
            actor_user_id=actor_user_id,
            seed_type=payload.seed_entity_type,
            seed_id=seed_id,
            seed_label=payload.seed_label,
        )

    append_timeline_event(
        db,
        org_id=org_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type="case_created",
        title=f"Case opened: {case.case_code}",
        details=case.hypothesis or case.title,
        payload={"case_code": case.case_code, "priority": case.priority},
        epistemic_label="observed_fact",
    )
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="hunt.case_created",
        target_type="hunt_case",
        target_id=str(case.id),
        details={"case_code": case.case_code, "priority": case.priority},
    )
    db.commit()
    return case


def update_case(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
    payload: HuntCaseUpdateRequest,
) -> HuntCase:
    old_status = case.status
    if payload.title is not None:
        cleaned = payload.title.strip()
        if not cleaned:
            raise HTTPException(status_code=422, detail="title must not be blank.")
        case.title = cleaned
    if payload.hypothesis is not None:
        case.hypothesis = payload.hypothesis.strip() or None
    if payload.summary is not None:
        case.summary = payload.summary.strip() or None
    if payload.status is not None:
        case.status = payload.status
        case.closed_at = datetime.now(UTC) if payload.status == "closed" else None
    if payload.priority is not None:
        case.priority = payload.priority
    if payload.classification is not None:
        case.classification = payload.classification
    if payload.tags is not None:
        case.tags = normalize_string_list(payload.tags)
    if payload.assigned_user_id is not None:
        case.assigned_user_id = _parse_optional_uuid(payload.assigned_user_id, "assigned_user_id")
    if payload.detection_artifacts is not None:
        case.detection_artifacts = [a.model_dump() for a in payload.detection_artifacts]
    if payload.is_preserved is not None:
        case.is_preserved = payload.is_preserved
        if payload.is_preserved:
            case.preserved_by_user_id = actor_user_id
            case.preserved_at = datetime.now(UTC)
    if payload.retention_hold_reason is not None:
        case.retention_hold_reason = payload.retention_hold_reason.strip() or None
    case.updated_at = datetime.now(UTC)

    ev_type = (
        "status_changed" if payload.status and payload.status != old_status else "case_updated"
    )
    append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type=ev_type,
        title=(
            f"Status: {old_status} -> {case.status}"
            if ev_type == "status_changed"
            else f"Updated case {case.case_code}"
        ),
        payload={"old_status": old_status, "new_status": case.status},
    )
    record_audit_event(
        db,
        organization_id=case.organization_id,
        actor_user_id=actor_user_id,
        action="hunt.case_updated",
        target_type="hunt_case",
        target_id=str(case.id),
        details={"case_code": case.case_code, "status": case.status},
    )
    db.commit()
    return case


def clone_case(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
) -> HuntCase:
    new_case = HuntCase(
        organization_id=case.organization_id,
        case_code=_next_case_code(db, case.organization_id),
        title=f"{case.title} (Clone)"[:240],
        hypothesis=case.hypothesis,
        summary=case.summary,
        status="open",
        priority=case.priority,
        classification=case.classification,
        tags=list(case.tags or []),
        detection_artifacts=list(case.detection_artifacts or []),
        owner_user_id=actor_user_id,
        cloned_from_case_id=case.id,
    )
    db.add(new_case)
    db.flush()

    old_nodes = list(
        db.execute(select(HuntNode).where(HuntNode.case_id == case.id)).scalars().all()
    )
    id_map: dict[UUID, UUID] = {}
    for n in old_nodes:
        copy_n = HuntNode(
            organization_id=case.organization_id,
            case_id=new_case.id,
            created_by_user_id=actor_user_id,
            node_type=n.node_type,
            node_key=n.node_key,
            label=n.label,
            defanged_value=n.defanged_value,
            ioc_id=n.ioc_id,
            threat_actor_id=n.threat_actor_id,
            malware_id=n.malware_id,
            campaign_id=n.campaign_id,
            vulnerability_id=n.vulnerability_id,
            certin_advisory_id=n.certin_advisory_id,
            intelligence_item_id=n.intelligence_item_id,
            node_metadata=dict(n.node_metadata or {}),
            source_name=n.source_name,
            reference_url=n.reference_url,
            confidence=n.confidence,
            epistemic_label=n.epistemic_label,
        )
        db.add(copy_n)
        db.flush()
        id_map[n.id] = copy_n.id

    old_edges = list(
        db.execute(select(HuntEdge).where(HuntEdge.case_id == case.id)).scalars().all()
    )
    for e in old_edges:
        src = id_map.get(e.source_node_id)
        dst = id_map.get(e.target_node_id)
        if src and dst and src != dst:
            db.add(
                HuntEdge(
                    organization_id=case.organization_id,
                    case_id=new_case.id,
                    source_node_id=src,
                    target_node_id=dst,
                    created_by_user_id=actor_user_id,
                    relation_type=e.relation_type,
                    label=e.label,
                    is_hypothesis=e.is_hypothesis,
                    source_name=e.source_name,
                    reference_url=e.reference_url,
                    confidence=e.confidence,
                    epistemic_label=e.epistemic_label,
                )
            )

    append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=new_case.id,
        actor_user_id=actor_user_id,
        event_type="case_cloned",
        title=f"Cloned from {case.case_code}",
        payload={"cloned_from_case_id": str(case.id), "nodes_copied": len(id_map)},
    )
    record_audit_event(
        db,
        organization_id=case.organization_id,
        actor_user_id=actor_user_id,
        action="hunt.case_cloned",
        target_type="hunt_case",
        target_id=str(new_case.id),
        details={"case_code": new_case.case_code, "cloned_from": case.case_code},
    )
    db.commit()
    return new_case


def add_node(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
    payload: HuntNodeCreateRequest,
) -> HuntNode:
    cleaned_url = _clean_optional_url(payload.reference_url)
    defanged = _defang_if_indicator(payload.node_type, payload.defanged_value or payload.label)
    key = (payload.node_key or f"{payload.node_type}:{payload.label.strip().lower()}")[:255]
    existing = db.execute(
        select(HuntNode).where(HuntNode.case_id == case.id).where(HuntNode.node_key == key)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=409, detail=f"Node key '{key}' already exists in this case."
        )

    node = HuntNode(
        organization_id=case.organization_id,
        case_id=case.id,
        created_by_user_id=actor_user_id,
        node_type=payload.node_type,
        node_key=key,
        label=defanged
        if payload.node_type in ("ioc", "domain", "ip", "url", "email")
        else payload.label.strip(),
        defanged_value=defanged,
        source_name=payload.source_name.strip(),
        reference_url=cleaned_url,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        node_metadata=dict(payload.metadata or {}),
    )
    db.add(node)
    db.flush()

    if payload.connect_from_node_id:
        src_id = _parse_optional_uuid(payload.connect_from_node_id, "connect_from_node_id")
        if src_id and src_id != node.id:
            db.add(
                HuntEdge(
                    organization_id=case.organization_id,
                    case_id=case.id,
                    source_node_id=src_id,
                    target_node_id=node.id,
                    created_by_user_id=actor_user_id,
                    relation_type=payload.relation_type,
                    is_hypothesis=payload.is_manual_pivot
                    or payload.relation_type == "analyst_hypothesis",
                    source_name=payload.source_name.strip(),
                    reference_url=cleaned_url,
                    confidence=payload.confidence,
                    epistemic_label=payload.epistemic_label,
                )
            )

    append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type="pivot_manual" if payload.is_manual_pivot else "node_added",
        title=f"{'Manual pivot' if payload.is_manual_pivot else 'Node added'}: {node.label}",
        payload={"node_id": str(node.id), "node_type": node.node_type},
        epistemic_label=node.epistemic_label,
    )
    db.commit()
    return node


def add_edge(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
    payload: HuntEdgeCreateRequest,
) -> HuntEdge:
    src_id = _parse_optional_uuid(payload.source_node_id, "source_node_id")
    dst_id = _parse_optional_uuid(payload.target_node_id, "target_node_id")
    if not src_id or not dst_id or src_id == dst_id:
        raise HTTPException(status_code=422, detail="Self-loop or invalid edge nodes rejected.")
    cleaned_url = _clean_optional_url(payload.reference_url)
    edge = HuntEdge(
        organization_id=case.organization_id,
        case_id=case.id,
        source_node_id=src_id,
        target_node_id=dst_id,
        created_by_user_id=actor_user_id,
        relation_type=payload.relation_type,
        label=payload.label.strip() if payload.label else None,
        is_hypothesis=payload.is_hypothesis or payload.relation_type == "analyst_hypothesis",
        source_name=payload.source_name.strip(),
        reference_url=cleaned_url,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
    )
    db.add(edge)
    append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type="edge_added",
        title=f"Edge added: {payload.relation_type}",
        payload={
            "source_node_id": str(src_id),
            "target_node_id": str(dst_id),
            "is_hypothesis": edge.is_hypothesis,
        },
        epistemic_label=edge.epistemic_label,
    )
    db.commit()
    return edge


def add_evidence(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
    payload: HuntEvidenceCreateRequest,
) -> HuntEvidence:
    cleaned_url = _clean_optional_url(payload.reference_url)
    node_id = _parse_optional_uuid(payload.node_id, "node_id")
    now = datetime.now(UTC)
    ev = HuntEvidence(
        organization_id=case.organization_id,
        case_id=case.id,
        node_id=node_id,
        created_by_user_id=actor_user_id,
        title=payload.title.strip(),
        collection_method=payload.collection_method,
        source_name=payload.source_name.strip(),
        reference_url=cleaned_url,
        defanged_indicator=(
            payload.defanged_indicator.strip() if payload.defanged_indicator else None
        ),
        summary=payload.summary.strip(),
        observed_at=payload.observed_at,
        collected_at=now,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        is_preserved=payload.is_preserved,
        retention_hold_reason=(
            payload.retention_hold_reason.strip() if payload.retention_hold_reason else None
        ),
        preserved_by_user_id=actor_user_id if payload.is_preserved else None,
        preserved_at=now if payload.is_preserved else None,
    )
    db.add(ev)
    append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type="evidence_added",
        title=f"Evidence: {ev.title}",
        details=ev.summary[:300],
        payload={"collection_method": ev.collection_method, "is_preserved": ev.is_preserved},
        epistemic_label=ev.epistemic_label,
    )
    db.commit()
    return ev


def add_note(
    db: Session,
    *,
    case: HuntCase,
    actor_user_id: UUID,
    payload: HuntNoteCreateRequest,
) -> HuntTimelineEvent:
    ev = append_timeline_event(
        db,
        org_id=case.organization_id,
        case_id=case.id,
        actor_user_id=actor_user_id,
        event_type=payload.event_type,
        title=payload.title.strip(),
        details=payload.details.strip() if payload.details else None,
        epistemic_label=payload.epistemic_label,
    )
    db.commit()
    return ev


def preserve_bookmark(
    db: Session,
    *,
    org_id: UUID,
    bookmark_id: UUID,
    actor_user_id: UUID,
    reason: str,
) -> IntelligenceBookmark:
    bm = db.execute(
        select(IntelligenceBookmark)
        .where(IntelligenceBookmark.id == bookmark_id)
        .where(IntelligenceBookmark.organization_id == org_id)
    ).scalar_one_or_none()
    if bm is None:
        raise HTTPException(status_code=404, detail="Bookmark not found.")
    bm.is_preserved = True
    bm.retention_hold_reason = reason.strip()
    bm.preserved_by_user_id = actor_user_id
    bm.preserved_at = datetime.now(UTC)
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="retention.preserved",
        target_type="intelligence_bookmark",
        target_id=str(bm.id),
        details={"reason": bm.retention_hold_reason},
    )
    db.commit()
    return bm


def build_replay_steps(events: list[HuntTimelineEvent]) -> list[dict[str, object]]:
    """Deterministic replay built solely from persisted hunt_timeline_events."""
    node_count = 0
    edge_count = 0
    out: list[dict[str, object]] = []
    for ev in sorted(events, key=lambda x: x.step_number):
        p = ev.payload or {}
        if ev.event_type in ("node_added", "pivot_manual"):
            node_count += 1
        elif ev.event_type == "edge_added":
            edge_count += 1
        elif ev.event_type == "pivot_executed":
            node_count += int(p.get("nodes_created") or 0)  # type: ignore[arg-type]
            edge_count += int(p.get("edges_created") or 0)  # type: ignore[arg-type]
        elif ev.event_type == "case_cloned":
            node_count = int(p.get("nodes_copied") or 0)  # type: ignore[arg-type]
        out.append(
            {
                "step_number": ev.step_number,
                "event_type": ev.event_type,
                "title": ev.title,
                "details": ev.details,
                "occurred_at": ev.occurred_at.isoformat(),
                "epistemic_label": ev.epistemic_label,
                "node_count_at_step": node_count,
                "edge_count_at_step": edge_count,
                "payload": p,
            }
        )
    return out
