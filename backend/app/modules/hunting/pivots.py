from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntEdge,
    HuntNode,
    HuntTimelineEvent,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCRiskAssessment,
    MalwareFamily,
    Vulnerability,
)


def append_timeline_event(
    db: Session,
    *,
    org_id: UUID,
    case_id: UUID,
    actor_user_id: UUID | None,
    event_type: str,
    title: str,
    details: str | None = None,
    payload: dict[str, object] | None = None,
    epistemic_label: str = "observed_fact",
) -> HuntTimelineEvent:
    max_step = int(
        db.execute(
            select(func.max(HuntTimelineEvent.step_number)).where(
                HuntTimelineEvent.case_id == case_id
            )
        ).scalar_one()
        or 0
    )
    now = datetime.now(UTC)
    ev = HuntTimelineEvent(
        organization_id=org_id,
        case_id=case_id,
        actor_user_id=actor_user_id,
        step_number=max_step + 1,
        event_type=event_type,
        title=title[:240],
        details=details,
        payload=payload or {},
        epistemic_label=epistemic_label,
        occurred_at=now,
    )
    db.add(ev)
    return ev


def _ensure_node(
    db: Session,
    *,
    org_id: UUID,
    case_id: UUID,
    actor_user_id: UUID,
    node_key: str,
    node_type: str,
    label: str,
    source_name: str,
    defanged_value: str | None = None,
    reference_url: str | None = None,
    confidence: int = 50,
    epistemic_label: str = "source_claim",
    metadata: dict[str, object] | None = None,
    fk_kwargs: dict[str, UUID] | None = None,
) -> tuple[HuntNode, bool]:
    existing = db.execute(
        select(HuntNode).where(HuntNode.case_id == case_id).where(HuntNode.node_key == node_key)
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False
    node = HuntNode(
        organization_id=org_id,
        case_id=case_id,
        created_by_user_id=actor_user_id,
        node_type=node_type,
        node_key=node_key[:255],
        label=label[:240],
        defanged_value=defanged_value,
        source_name=source_name[:160],
        reference_url=reference_url,
        confidence=confidence,
        epistemic_label=epistemic_label,
        node_metadata=metadata or {},
        **(fk_kwargs or {}),
    )
    db.add(node)
    db.flush()
    return node, True


def _ensure_edge(
    db: Session,
    *,
    org_id: UUID,
    case_id: UUID,
    actor_user_id: UUID,
    source_node_id: UUID,
    target_node_id: UUID,
    relation_type: str,
    source_name: str,
    label: str | None = None,
    is_hypothesis: bool = False,
    confidence: int = 50,
    epistemic_label: str = "source_claim",
) -> bool:
    if source_node_id == target_node_id:
        return False
    existing = db.execute(
        select(HuntEdge)
        .where(HuntEdge.case_id == case_id)
        .where(HuntEdge.source_node_id == source_node_id)
        .where(HuntEdge.target_node_id == target_node_id)
        .where(HuntEdge.relation_type == relation_type)
    ).scalar_one_or_none()
    if existing is not None:
        return False
    edge = HuntEdge(
        organization_id=org_id,
        case_id=case_id,
        source_node_id=source_node_id,
        target_node_id=target_node_id,
        created_by_user_id=actor_user_id,
        relation_type=relation_type,
        label=label,
        is_hypothesis=is_hypothesis,
        source_name=source_name[:160],
        confidence=confidence,
        epistemic_label=epistemic_label,
    )
    db.add(edge)
    return True


def execute_local_pivot(
    db: Session,
    *,
    org_id: UUID,
    case_id: UUID,
    actor_user_id: UUID,
    node: HuntNode,
) -> dict[str, object]:
    """Offline-first deterministic pivot across visible M12-M27 DB records."""
    nodes_created = 0
    edges_created = 0
    unavailable_notes: list[str] = []

    if node.ioc_id is not None:
        ioc = db.execute(
            select(IOC).where(IOC.id == node.ioc_id).where(IOC.organization_id == org_id)
        ).scalar_one_or_none()
        if ioc is not None:
            enr_rows = list(
                db.execute(
                    select(IOCEnrichmentRecord)
                    .where(IOCEnrichmentRecord.organization_id == org_id)
                    .where(IOCEnrichmentRecord.ioc_id == ioc.id)
                    .order_by(IOCEnrichmentRecord.queried_at.desc())
                    .limit(12)
                )
                .scalars()
                .all()
            )
            if not enr_rows:
                unavailable_notes.append(
                    "No M22 enrichment records cached locally (not assumed benign)."
                )
            for rec in enr_rows:
                if rec.status in (
                    "timeout",
                    "rate_limited",
                    "error",
                    "ssrf_blocked",
                    "unsupported",
                ):
                    unavailable_notes.append(f"{rec.provider}: {rec.status}")
                    continue
                if rec.status != "ok":
                    continue
                data = rec.normalized_data or {}
                for ip_val in data.get("resolved_ips", []) if isinstance(data, dict) else []:
                    target, created = _ensure_node(
                        db,
                        org_id=org_id,
                        case_id=case_id,
                        actor_user_id=actor_user_id,
                        node_key=f"ip:{ip_val}",
                        node_type="ip",
                        label=str(ip_val).replace(".", "[.]"),
                        defanged_value=str(ip_val).replace(".", "[.]"),
                        source_name=f"M22:{rec.provider}",
                        epistemic_label="source_claim",
                        confidence=65,
                    )
                    nodes_created += int(created)
                    edges_created += int(
                        _ensure_edge(
                            db,
                            org_id=org_id,
                            case_id=case_id,
                            actor_user_id=actor_user_id,
                            source_node_id=node.id,
                            target_node_id=target.id,
                            relation_type="resolves_to",
                            source_name=f"M22:{rec.provider}",
                            confidence=65,
                        )
                    )
                asn_val = data.get("asn") if isinstance(data, dict) else None
                if asn_val:
                    asn_str = str(asn_val)
                    target, created = _ensure_node(
                        db,
                        org_id=org_id,
                        case_id=case_id,
                        actor_user_id=actor_user_id,
                        node_key=f"asn:{asn_str}",
                        node_type="asn",
                        label=f"AS{asn_str.lstrip('AS')}",
                        source_name=f"M22:{rec.provider}",
                        confidence=65,
                    )
                    nodes_created += int(created)
                    edges_created += int(
                        _ensure_edge(
                            db,
                            org_id=org_id,
                            case_id=case_id,
                            actor_user_id=actor_user_id,
                            source_node_id=node.id,
                            target_node_id=target.id,
                            relation_type="hosted_in_asn",
                            source_name=f"M22:{rec.provider}",
                            confidence=65,
                        )
                    )
            risk = db.execute(
                select(IOCRiskAssessment)
                .where(IOCRiskAssessment.organization_id == org_id)
                .where(IOCRiskAssessment.ioc_id == ioc.id)
                .order_by(IOCRiskAssessment.assessed_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if risk is not None:
                meta = dict(node.node_metadata or {})
                meta["risk_band"] = risk.risk_band
                meta["risk_score"] = risk.risk_score
                node.node_metadata = meta
            else:
                unavailable_notes.append("No M23 risk assessment recorded (status: unknown).")

    elif node.threat_actor_id is not None:
        camps = list(
            db.execute(
                select(Campaign)
                .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
                .limit(10)
            )
            .scalars()
            .all()
        )
        if not camps:
            unavailable_notes.append("No linked campaigns found in local database.")
    elif node.campaign_id is not None:
        camp = db.execute(
            select(Campaign)
            .where(Campaign.id == node.campaign_id)
            .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
        ).scalar_one_or_none()
        if camp is not None:
            for cve in camp.cve_ids or []:
                vuln = db.execute(
                    select(Vulnerability)
                    .where(Vulnerability.cve_id == str(cve).upper())
                    .where(
                        or_(
                            Vulnerability.organization_id.is_(None),
                            Vulnerability.organization_id == org_id,
                        )
                    )
                ).scalar_one_or_none()
                target, created = _ensure_node(
                    db,
                    org_id=org_id,
                    case_id=case_id,
                    actor_user_id=actor_user_id,
                    node_key=f"cve:{str(cve).upper()}",
                    node_type="vulnerability",
                    label=str(cve).upper(),
                    source_name=f"M26:{camp.name}",
                    confidence=60,
                    fk_kwargs={"vulnerability_id": vuln.id} if vuln else None,
                )
                nodes_created += int(created)
                edges_created += int(
                    _ensure_edge(
                        db,
                        org_id=org_id,
                        case_id=case_id,
                        actor_user_id=actor_user_id,
                        source_node_id=node.id,
                        target_node_id=target.id,
                        relation_type="exploits_cve",
                        source_name=f"M26:{camp.name}",
                        confidence=60,
                    )
                )
    elif node.vulnerability_id is not None:
        vuln = db.execute(
            select(Vulnerability)
            .where(Vulnerability.id == node.vulnerability_id)
            .where(
                or_(
                    Vulnerability.organization_id.is_(None),
                    Vulnerability.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if vuln is not None:
            advs = list(
                db.execute(
                    select(CertInAdvisory)
                    .where(
                        or_(
                            CertInAdvisory.organization_id.is_(None),
                            CertInAdvisory.organization_id == org_id,
                        )
                    )
                    .limit(50)
                )
                .scalars()
                .all()
            )
            for adv in advs:
                if vuln.cve_id in {c.upper() for c in (adv.cve_ids or [])}:
                    target, created = _ensure_node(
                        db,
                        org_id=org_id,
                        case_id=case_id,
                        actor_user_id=actor_user_id,
                        node_key=f"certin:{adv.id}",
                        node_type="certin_advisory",
                        label=adv.advisory_id,
                        source_name="CERT-In",
                        reference_url=adv.original_url,
                        confidence=75,
                        fk_kwargs={"certin_advisory_id": adv.id},
                    )
                    nodes_created += int(created)
                    edges_created += int(
                        _ensure_edge(
                            db,
                            org_id=org_id,
                            case_id=case_id,
                            actor_user_id=actor_user_id,
                            source_node_id=node.id,
                            target_node_id=target.id,
                            relation_type="references",
                            source_name="CERT-In",
                            confidence=75,
                        )
                    )
    elif node.malware_id is not None:
        mw = db.execute(
            select(MalwareFamily)
            .where(MalwareFamily.id == node.malware_id)
            .where(
                or_(
                    MalwareFamily.organization_id.is_(None),
                    MalwareFamily.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if mw is None:
            unavailable_notes.append("Malware record not found locally.")
    elif node.certin_advisory_id is not None:
        adv = db.execute(
            select(CertInAdvisory)
            .where(CertInAdvisory.id == node.certin_advisory_id)
            .where(
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if adv is not None:
            for cve in adv.cve_ids or []:
                target, created = _ensure_node(
                    db,
                    org_id=org_id,
                    case_id=case_id,
                    actor_user_id=actor_user_id,
                    node_key=f"cve:{str(cve).upper()}",
                    node_type="vulnerability",
                    label=str(cve).upper(),
                    source_name=adv.advisory_id,
                    confidence=75,
                )
                nodes_created += int(created)
                edges_created += int(
                    _ensure_edge(
                        db,
                        org_id=org_id,
                        case_id=case_id,
                        actor_user_id=actor_user_id,
                        source_node_id=node.id,
                        target_node_id=target.id,
                        relation_type="references",
                        source_name=adv.advisory_id,
                        confidence=75,
                    )
                )
    elif node.intelligence_item_id is not None:
        it = db.execute(
            select(IntelligenceItem)
            .where(IntelligenceItem.id == node.intelligence_item_id)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if it is None:
            unavailable_notes.append("Intelligence item not found locally.")
    else:
        unavailable_notes.append(
            "No local DB foreign key attached; use manual pivot to link artifacts offline."
        )

    ev_type = "pivot_executed" if (nodes_created > 0 or edges_created > 0) else "pivot_unavailable"
    summary = (
        f"Local pivot from {node.label}: {nodes_created} nodes, {edges_created} edges added."
        if ev_type == "pivot_executed"
        else f"Local pivot from {node.label} produced no new links."
    )
    if unavailable_notes:
        summary += " Notes: " + "; ".join(unavailable_notes)

    append_timeline_event(
        db,
        org_id=org_id,
        case_id=case_id,
        actor_user_id=actor_user_id,
        event_type=ev_type,
        title=f"Pivot: {node.label}",
        details=summary,
        payload={
            "node_id": str(node.id),
            "nodes_created": nodes_created,
            "edges_created": edges_created,
            "unavailable_notes": unavailable_notes,
        },
        epistemic_label="observed_fact" if ev_type == "pivot_executed" else "not_established",
    )
    return {
        "status": ev_type,
        "nodes_created": nodes_created,
        "edges_created": edges_created,
        "unavailable_notes": unavailable_notes,
    }


def build_recommended_next_steps(
    nodes: list[HuntNode],
    edges: list[HuntEdge],
) -> list[dict[str, str]]:
    """Deterministic analyst suggestions explicitly marked as hypothesis."""
    steps: list[dict[str, str]] = []
    if not nodes:
        steps.append(
            {
                "action": "Seed an initial IOC, CVE, actor, or campaign node.",
                "epistemic_label": "hypothesis",
            }
        )
        return steps
    if any(n.node_type == "ioc" for n in nodes):
        steps.append(
            {
                "action": "Run local pivot on IOC nodes to inspect M22 enrichment & M23 risk.",
                "epistemic_label": "hypothesis",
            }
        )
    if any(e.is_hypothesis for e in edges):
        steps.append(
            {
                "action": "Verify dashed hypothesis edges with corroborating evidence.",
                "epistemic_label": "hypothesis",
            }
        )
    steps.append(
        {
            "action": "Preserve key evidence items and draft a report in M36 Report Studio.",
            "epistemic_label": "hypothesis",
        }
    )
    return steps
