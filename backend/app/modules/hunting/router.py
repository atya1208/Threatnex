from __future__ import annotations

import json
from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    HuntCase,
    HuntEdge,
    HuntEvidence,
    HuntNode,
    HuntTimelineEvent,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.hunting.pivots import build_recommended_next_steps, execute_local_pivot
from app.modules.hunting.retention import (
    list_or_default_policies,
    run_retention_dry_run,
    upsert_policy,
)
from app.modules.hunting.schemas import (
    DataClass,
    HuntCaseCounts,
    HuntCaseCreateRequest,
    HuntCaseDetailResponse,
    HuntCaseListResponse,
    HuntCaseSummaryResponse,
    HuntCaseUpdateRequest,
    HuntEdgeCreateRequest,
    HuntEdgeResponse,
    HuntEvidenceCreateRequest,
    HuntEvidenceResponse,
    HuntNodeCreateRequest,
    HuntNodeResponse,
    HuntNoteCreateRequest,
    HuntPriority,
    HuntStatus,
    HuntTimelineEventResponse,
    PreserveRequest,
    RetentionPolicyUpdateRequest,
)
from app.modules.hunting.service import (
    add_edge,
    add_evidence,
    add_node,
    add_note,
    build_replay_steps,
    clone_case,
    create_case,
    preserve_bookmark,
    update_case,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/hunting", tags=["Threat Hunting Room"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _get_case(db: Session, org_id: UUID, case_id: UUID) -> HuntCase:
    row = db.execute(
        select(HuntCase).where(HuntCase.id == case_id).where(HuntCase.organization_id == org_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Hunt case not found.")
    return row


def _to_summary(
    c: HuntCase, *, node_count: int = 0, edge_count: int = 0, evidence_count: int = 0
) -> HuntCaseSummaryResponse:
    return HuntCaseSummaryResponse(
        id=str(c.id),
        case_code=c.case_code,
        title=c.title,
        status=c.status,  # type: ignore[arg-type]
        priority=c.priority,  # type: ignore[arg-type]
        classification=c.classification,  # type: ignore[arg-type]
        tags=list(c.tags or []),
        is_preserved=bool(c.is_preserved),
        cloned_from_case_id=str(c.cloned_from_case_id) if c.cloned_from_case_id else None,
        node_count=node_count,
        edge_count=edge_count,
        evidence_count=evidence_count,
        created_at=c.created_at.isoformat(),
        updated_at=c.updated_at.isoformat(),
    )


def _to_node_resp(n: HuntNode) -> HuntNodeResponse:
    return HuntNodeResponse(
        id=str(n.id),
        node_type=n.node_type,
        node_key=n.node_key,
        label=n.label,
        defanged_value=n.defanged_value,
        ioc_id=str(n.ioc_id) if n.ioc_id else None,
        threat_actor_id=str(n.threat_actor_id) if n.threat_actor_id else None,
        malware_id=str(n.malware_id) if n.malware_id else None,
        campaign_id=str(n.campaign_id) if n.campaign_id else None,
        vulnerability_id=str(n.vulnerability_id) if n.vulnerability_id else None,
        certin_advisory_id=str(n.certin_advisory_id) if n.certin_advisory_id else None,
        intelligence_item_id=str(n.intelligence_item_id) if n.intelligence_item_id else None,
        metadata=dict(n.node_metadata or {}),
        source_name=n.source_name,
        reference_url=n.reference_url,
        confidence=int(n.confidence),
        epistemic_label=n.epistemic_label,
        collected_at=n.collected_at.isoformat(),
    )


def _to_edge_resp(e: HuntEdge) -> HuntEdgeResponse:
    return HuntEdgeResponse(
        id=str(e.id),
        source_node_id=str(e.source_node_id),
        target_node_id=str(e.target_node_id),
        relation_type=e.relation_type,
        label=e.label,
        is_hypothesis=bool(e.is_hypothesis),
        source_name=e.source_name,
        reference_url=e.reference_url,
        confidence=int(e.confidence),
        epistemic_label=e.epistemic_label,
        collected_at=e.collected_at.isoformat(),
    )


def _to_evidence_resp(ev: HuntEvidence) -> HuntEvidenceResponse:
    return HuntEvidenceResponse(
        id=str(ev.id),
        node_id=str(ev.node_id) if ev.node_id else None,
        title=ev.title,
        collection_method=ev.collection_method,
        source_name=ev.source_name,
        reference_url=ev.reference_url,
        defanged_indicator=ev.defanged_indicator,
        summary=ev.summary,
        observed_at=ev.observed_at.isoformat() if ev.observed_at else None,
        collected_at=ev.collected_at.isoformat(),
        confidence=int(ev.confidence),
        epistemic_label=ev.epistemic_label,
        is_preserved=bool(ev.is_preserved),
        retention_hold_reason=ev.retention_hold_reason,
    )


@router.get("/cases", response_model=HuntCaseListResponse)
def list_cases(
    case_status: HuntStatus | None = Query(default=None, alias="status"),  # noqa: B008
    priority: HuntPriority | None = Query(default=None),  # noqa: B008
    tag: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntCaseListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_cases = list(
        db.execute(
            select(HuntCase)
            .where(HuntCase.organization_id == org_id)
            .order_by(HuntCase.updated_at.desc())
        )
        .scalars()
        .all()
    )
    all_nodes = list(
        db.execute(select(HuntNode).where(HuntNode.organization_id == org_id)).scalars().all()
    )
    all_edges = list(
        db.execute(select(HuntEdge).where(HuntEdge.organization_id == org_id)).scalars().all()
    )
    all_ev = list(
        db.execute(select(HuntEvidence).where(HuntEvidence.organization_id == org_id))
        .scalars()
        .all()
    )
    nc = Counter(n.case_id for n in all_nodes)
    ec = Counter(e.case_id for e in all_edges)
    evc = Counter(ev.case_id for ev in all_ev)
    sc = Counter(c.status for c in all_cases)

    q = search.strip().lower() if search else None
    t_norm = tag.strip().lower() if tag else None
    filtered = [
        c
        for c in all_cases
        if (case_status is None or c.status == case_status)
        and (priority is None or c.priority == priority)
        and (t_norm is None or t_norm in {x.lower() for x in (c.tags or [])})
        and (q is None or q in f"{c.case_code} {c.title} {c.hypothesis or ''}".lower())
    ]
    page = filtered[offset : offset + limit]
    return HuntCaseListResponse(
        items=[
            _to_summary(
                c,
                node_count=nc.get(c.id, 0),
                edge_count=ec.get(c.id, 0),
                evidence_count=evc.get(c.id, 0),
            )
            for c in page
        ],
        total=len(filtered),
        limit=limit,
        offset=offset,
        counts=HuntCaseCounts(
            total=len(all_cases),
            open=sc.get("open", 0),
            active=sc.get("active", 0),
            monitoring=sc.get("monitoring", 0),
            closed=sc.get("closed", 0),
            preserved=sum(1 for c in all_cases if c.is_preserved),
        ),
    )


@router.post("/cases", response_model=HuntCaseSummaryResponse, status_code=status.HTTP_201_CREATED)
def post_case(
    payload: HuntCaseCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntCaseSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = create_case(db, org_id=user.organization_id, actor_user_id=user.id, payload=payload)
    return _to_summary(c)


@router.get("/cases/{case_id}", response_model=HuntCaseDetailResponse)
def get_case_detail(
    case_id: UUID,
    max_nodes: int = Query(default=60, ge=1, le=200),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntCaseDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    all_nodes = list(
        db.execute(
            select(HuntNode).where(HuntNode.case_id == c.id).order_by(HuntNode.created_at.asc())
        )
        .scalars()
        .all()
    )
    visible_nodes = all_nodes[:max_nodes]
    visible_ids = {n.id for n in visible_nodes}
    edges = [
        e
        for e in db.execute(select(HuntEdge).where(HuntEdge.case_id == c.id)).scalars().all()
        if e.source_node_id in visible_ids and e.target_node_id in visible_ids
    ]
    ev_rows = list(
        db.execute(
            select(HuntEvidence)
            .where(HuntEvidence.case_id == c.id)
            .order_by(HuntEvidence.collected_at.desc())
        )
        .scalars()
        .all()
    )
    timeline = list(
        db.execute(
            select(HuntTimelineEvent)
            .where(HuntTimelineEvent.case_id == c.id)
            .order_by(HuntTimelineEvent.step_number.asc())
        )
        .scalars()
        .all()
    )
    base = _to_summary(
        c, node_count=len(all_nodes), edge_count=len(edges), evidence_count=len(ev_rows)
    )
    return HuntCaseDetailResponse(
        **base.model_dump(),
        hypothesis=c.hypothesis,
        summary=c.summary,
        retention_hold_reason=c.retention_hold_reason,
        closed_at=c.closed_at.isoformat() if c.closed_at else None,
        detection_artifacts=list(c.detection_artifacts or []),
        nodes=[_to_node_resp(n) for n in visible_nodes],
        nodes_total=len(all_nodes),
        truncated=len(all_nodes) > max_nodes,
        edges=[_to_edge_resp(e) for e in edges],
        evidence=[_to_evidence_resp(ev) for ev in ev_rows],
        timeline_events=[
            HuntTimelineEventResponse(
                id=str(t.id),
                step_number=int(t.step_number),
                event_type=t.event_type,
                title=t.title,
                details=t.details,
                payload=dict(t.payload or {}),
                epistemic_label=t.epistemic_label,
                occurred_at=t.occurred_at.isoformat(),
            )
            for t in timeline
        ],
        recommended_next_steps=build_recommended_next_steps(visible_nodes, edges),
    )


@router.patch("/cases/{case_id}", response_model=HuntCaseSummaryResponse)
def patch_case(
    case_id: UUID,
    payload: HuntCaseUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntCaseSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    updated = update_case(db, case=c, actor_user_id=user.id, payload=payload)
    return _to_summary(updated)


@router.post(
    "/cases/{case_id}/clone",
    response_model=HuntCaseSummaryResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_clone_case(
    case_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntCaseSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    cloned = clone_case(db, case=c, actor_user_id=user.id)
    return _to_summary(cloned)


@router.post(
    "/cases/{case_id}/nodes",
    response_model=HuntNodeResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_node(
    case_id: UUID,
    payload: HuntNodeCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntNodeResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    return _to_node_resp(add_node(db, case=c, actor_user_id=user.id, payload=payload))


@router.post(
    "/cases/{case_id}/edges",
    response_model=HuntEdgeResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_edge(
    case_id: UUID,
    payload: HuntEdgeCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntEdgeResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    return _to_edge_resp(add_edge(db, case=c, actor_user_id=user.id, payload=payload))


@router.post("/cases/{case_id}/nodes/{node_id}/pivot")
def post_pivot(
    case_id: UUID,
    node_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    node = db.execute(
        select(HuntNode).where(HuntNode.id == node_id).where(HuntNode.case_id == c.id)
    ).scalar_one_or_none()
    if node is None:
        raise HTTPException(status_code=404, detail="Hunt node not found.")
    result = execute_local_pivot(
        db,
        org_id=user.organization_id,
        case_id=c.id,
        actor_user_id=user.id,
        node=node,
    )
    db.commit()
    return result


@router.post(
    "/cases/{case_id}/evidence",
    response_model=HuntEvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_evidence(
    case_id: UUID,
    payload: HuntEvidenceCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntEvidenceResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    return _to_evidence_resp(add_evidence(db, case=c, actor_user_id=user.id, payload=payload))


@router.post(
    "/cases/{case_id}/notes",
    response_model=HuntTimelineEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_note(
    case_id: UUID,
    payload: HuntNoteCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> HuntTimelineEventResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    t = add_note(db, case=c, actor_user_id=user.id, payload=payload)
    return HuntTimelineEventResponse(
        id=str(t.id),
        step_number=int(t.step_number),
        event_type=t.event_type,
        title=t.title,
        details=t.details,
        payload=dict(t.payload or {}),
        epistemic_label=t.epistemic_label,
        occurred_at=t.occurred_at.isoformat(),
    )


@router.get("/cases/{case_id}/replay")
def get_replay(
    case_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    events = list(
        db.execute(
            select(HuntTimelineEvent)
            .where(HuntTimelineEvent.case_id == c.id)
            .order_by(HuntTimelineEvent.step_number.asc())
        )
        .scalars()
        .all()
    )
    steps = build_replay_steps(events)
    return {"case_code": c.case_code, "total_steps": len(steps), "steps": steps}


@router.get("/cases/{case_id}/export")
def export_case_json(
    case_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    c = _get_case(db, user.organization_id, case_id)
    nodes = list(db.execute(select(HuntNode).where(HuntNode.case_id == c.id)).scalars().all())
    edges = list(db.execute(select(HuntEdge).where(HuntEdge.case_id == c.id)).scalars().all())
    ev = list(db.execute(select(HuntEvidence).where(HuntEvidence.case_id == c.id)).scalars().all())
    timeline = list(
        db.execute(
            select(HuntTimelineEvent)
            .where(HuntTimelineEvent.case_id == c.id)
            .order_by(HuntTimelineEvent.step_number.asc())
        )
        .scalars()
        .all()
    )
    bundle = {
        "case": _to_summary(
            c, node_count=len(nodes), edge_count=len(edges), evidence_count=len(ev)
        ).model_dump(),
        "hypothesis": c.hypothesis,
        "detection_artifacts": list(c.detection_artifacts or []),
        "nodes": [_to_node_resp(n).model_dump() for n in nodes],
        "edges": [_to_edge_resp(e).model_dump() for e in edges],
        "evidence": [_to_evidence_resp(x).model_dump() for x in ev],
        "replay_steps": build_replay_steps(timeline),
    }
    return Response(
        content=json.dumps(bundle, indent=2).encode("utf-8"),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{c.case_code}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/retention/policies")
def get_retention_policies(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.AUDIT_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[dict[str, object]]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    return list_or_default_policies(db, user.organization_id)


@router.patch("/retention/policies/{data_class}")
def patch_retention_policy(
    data_class: DataClass,
    payload: RetentionPolicyUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = upsert_policy(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        data_class=data_class,
        retention_hours=payload.retention_hours,
        auto_cleanup_enabled=payload.auto_cleanup_enabled,
        protect_case_evidence=payload.protect_case_evidence,
        protect_report_linked=payload.protect_report_linked,
    )
    return {
        "data_class": row.data_class,
        "retention_hours": int(row.retention_hours),
        "auto_cleanup_enabled": bool(row.auto_cleanup_enabled),
        "protect_case_evidence": bool(row.protect_case_evidence),
        "protect_report_linked": bool(row.protect_report_linked),
    }


@router.post("/retention/dry-run")
def post_retention_dry_run(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    return run_retention_dry_run(db, org_id=user.organization_id, actor_user_id=user.id)


@router.post("/bookmarks/{bookmark_id}/preserve")
def post_preserve_bookmark(
    bookmark_id: UUID,
    payload: PreserveRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    bm = preserve_bookmark(
        db,
        org_id=user.organization_id,
        bookmark_id=bookmark_id,
        actor_user_id=user.id,
        reason=payload.reason,
    )
    return {
        "id": str(bm.id),
        "is_preserved": bool(bm.is_preserved),
        "retention_hold_reason": bm.retention_hold_reason,
    }
