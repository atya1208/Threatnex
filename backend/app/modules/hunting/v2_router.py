from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    HuntCase,
    HuntCaseDecision,
    HuntInternalSearch,
    HuntQueueItem,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.hunting.v2_schemas import (
    CaseDecisionResponse,
    CreateInternalSearchRequest,
    CreateQueueItemRequest,
    InternalSearchResponse,
    PromoteQueueResponse,
    QueueItemResponse,
    QueuePriority,
    QueueStatus,
    UpdateQueueItemRequest,
    UpsertCaseDecisionRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/hunting", tags=["Threat Hunting Room v2"])

PIVOT_RULES_CATALOG: tuple[dict[str, object], ...] = (
    {
        "rule_id": "PR-IP-01",
        "artifact_type": "ip",
        "title": "Passive DNS & Co-Hosted Domain Pivot",
        "internal_sources": ["firewall", "proxy", "dns"],
        "osint_tools": ["ViewDNS.info", "Shodan", "Censys Search", "GreyNoise Visualizer"],
        "goal": (
            "Identify co-hosted C2 domains, open services, and scanner noise vs targeted access."
        ),
    },
    {
        "rule_id": "PR-DOM-01",
        "artifact_type": "domain",
        "title": "Certificate & Subdomain Expansion",
        "internal_sources": ["dns", "proxy", "email"],
        "osint_tools": ["crt.sh", "urlscan.io", "MXToolbox", "Wayback Machine"],
        "goal": "Uncover lookalike phishing infrastructure and shared TLS certificates.",
    },
    {
        "rule_id": "PR-HASH-01",
        "artifact_type": "hash",
        "title": "Endpoint Execution & C2 Extraction",
        "internal_sources": ["edr", "siem"],
        "osint_tools": ["MalwareBazaar", "VirusTotal", "Hybrid Analysis", "ANY.RUN Public"],
        "goal": "Extract parent/child process chains, dropped files, and beacon destinations.",
    },
    {
        "rule_id": "PR-CVE-01",
        "artifact_type": "cve",
        "title": "Perimeter Exploitation & WAF Sweep",
        "internal_sources": ["firewall", "siem", "ndr"],
        "osint_tools": ["CISA KEV", "AttackerKB", "Exploit-DB", "CERT-In"],
        "goal": "Detect active exploit probes against exposed perimeter appliances.",
    },
    {
        "rule_id": "PR-EMAIL-01",
        "artifact_type": "email",
        "title": "Sender Infrastructure & Credential Exposure",
        "internal_sources": ["email", "siem"],
        "osint_tools": ["MXToolbox", "Have I Been Pwned", "crt.sh"],
        "goal": "Trace spearphishing sender relays, SPF/DMARC alignment, and targeted mailboxes.",
    },
)


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_queue_resp(item: HuntQueueItem) -> QueueItemResponse:
    return QueueItemResponse(
        id=str(item.id),
        organization_id=str(item.organization_id),
        queue_code=item.queue_code,
        title=item.title,
        artifact_type=item.artifact_type,
        artifact_value=item.artifact_value,
        source_ref=item.source_ref,
        priority=item.priority,  # type: ignore[arg-type]
        status=item.status,  # type: ignore[arg-type]
        hypothesis=item.hypothesis,
        promoted_case_id=str(item.promoted_case_id) if item.promoted_case_id else None,
        assigned_to_user_id=str(item.assigned_to_user_id) if item.assigned_to_user_id else None,
        created_by_user_id=str(item.created_by_user_id) if item.created_by_user_id else None,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


def _to_search_resp(item: HuntInternalSearch) -> InternalSearchResponse:
    return InternalSearchResponse(
        id=str(item.id),
        organization_id=str(item.organization_id),
        hunt_case_id=str(item.hunt_case_id),
        platform=item.platform,  # type: ignore[arg-type]
        query_text=item.query_text,
        time_window=item.time_window,
        hit_count=item.hit_count,
        finding_summary=item.finding_summary,
        executed_by_user_id=str(item.executed_by_user_id) if item.executed_by_user_id else None,
        executed_at=item.executed_at,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


def _to_decision_resp(item: HuntCaseDecision) -> CaseDecisionResponse:
    return CaseDecisionResponse(
        id=str(item.id),
        organization_id=str(item.organization_id),
        hunt_case_id=str(item.hunt_case_id),
        verdict=item.verdict,  # type: ignore[arg-type]
        confidence=item.confidence,  # type: ignore[arg-type]
        rationale=item.rationale,
        recommended_actions=list(item.recommended_actions or []),
        escalated_to_ir=item.escalated_to_ir,
        decided_by_user_id=str(item.decided_by_user_id) if item.decided_by_user_id else None,
        decided_at=item.decided_at,
        created_at=item.created_at,
        updated_at=item.updated_at,
    )


@router.get("/pivot-rules")
def list_pivot_rules(
    artifact_type: str | None = None,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, object]:
    """Return deterministic offline pivot rules by artifact type."""
    _sess, _user = auth
    norm = artifact_type.strip().lower() if artifact_type else None
    items = [r for r in PIVOT_RULES_CATALOG if not norm or r["artifact_type"] == norm]
    return {"total": len(items), "items": items}


@router.get("/queue", response_model=list[QueueItemResponse])
def list_hunt_queue(
    status: QueueStatus | None = None,
    priority: QueuePriority | None = None,
    limit: int = Query(default=50, ge=1, le=200),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[QueueItemResponse]:
    """List org-scoped threat hunting queue leads."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    filters = [HuntQueueItem.organization_id == user.organization_id]
    if status:
        filters.append(HuntQueueItem.status == status)
    if priority:
        filters.append(HuntQueueItem.priority == priority)

    rows = (
        db.execute(
            select(HuntQueueItem)
            .where(*filters)
            .order_by(HuntQueueItem.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_to_queue_resp(r) for r in rows]


@router.post("/queue", response_model=QueueItemResponse, status_code=201)
def create_hunt_queue_item(
    payload: CreateQueueItemRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> QueueItemResponse:
    """Enqueue a new hunting lead for analyst triage."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    count = (
        db.execute(
            select(func.count(HuntQueueItem.id)).where(
                HuntQueueItem.organization_id == user.organization_id
            )
        ).scalar_one()
        or 0
    )
    item = HuntQueueItem(
        organization_id=user.organization_id,
        queue_code=f"HQ-{count + 1:03d}",
        title=payload.title.strip(),
        artifact_type=payload.artifact_type,
        artifact_value=payload.artifact_value.strip(),
        source_ref=payload.source_ref.strip() if payload.source_ref else None,
        priority=payload.priority,
        status="queued",
        hypothesis=payload.hypothesis.strip() if payload.hypothesis else None,
        created_by_user_id=user.id,
    )
    db.add(item)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="hunt_queue.created",
        target_type="hunt_queue_item",
        target_id=str(item.id),
        details={"code": item.queue_code, "artifact_type": item.artifact_type},
    )
    db.commit()
    db.refresh(item)
    return _to_queue_resp(item)


@router.patch("/queue/{item_id}", response_model=QueueItemResponse)
def update_hunt_queue_item(
    item_id: UUID,
    payload: UpdateQueueItemRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> QueueItemResponse:
    """Claim, reprioritize, or dismiss a hunt queue lead."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    item = db.execute(
        select(HuntQueueItem).where(
            HuntQueueItem.id == item_id,
            HuntQueueItem.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Hunt queue item not found.")

    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(item, k, v.strip() if isinstance(v, str) else v)
    if updates.get("status") == "claimed" and item.assigned_to_user_id is None:
        item.assigned_to_user_id = user.id

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="hunt_queue.updated",
        target_type="hunt_queue_item",
        target_id=str(item.id),
        details={"code": item.queue_code, "status": item.status},
    )
    db.commit()
    db.refresh(item)
    return _to_queue_resp(item)


@router.post("/queue/{item_id}/promote", response_model=PromoteQueueResponse, status_code=201)
def promote_queue_item_to_case(
    item_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> PromoteQueueResponse:
    """One-click promote a queued hunting lead into an active HuntCase."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    item = db.execute(
        select(HuntQueueItem).where(
            HuntQueueItem.id == item_id,
            HuntQueueItem.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Hunt queue item not found.")
    if item.status == "promoted" and item.promoted_case_id is not None:
        raise HTTPException(status_code=409, detail="Hunt queue item is already promoted.")

    case_count = (
        db.execute(
            select(func.count(HuntCase.id)).where(HuntCase.organization_id == user.organization_id)
        ).scalar_one()
        or 0
    )
    case_code = f"HUNT-{case_count + 1:04d}"
    case = HuntCase(
        organization_id=user.organization_id,
        case_code=case_code,
        title=item.title,
        hypothesis=item.hypothesis or f"Investigate {item.artifact_type}: {item.artifact_value}",
        status="open",
        priority=item.priority,
        classification="tlp_amber",
        owner_user_id=user.id,
    )
    db.add(case)
    db.flush()

    item.status = "promoted"
    item.promoted_case_id = case.id
    item.assigned_to_user_id = user.id

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="hunt_queue.promoted",
        target_type="hunt_queue_item",
        target_id=str(item.id),
        details={"queue_code": item.queue_code, "hunt_case_code": case.case_code},
    )
    db.commit()
    db.refresh(item)
    return PromoteQueueResponse(
        queue_item=_to_queue_resp(item),
        hunt_case_id=str(case.id),
        hunt_case_code=case.case_code,
    )


def _require_case(db: Session, org_id: UUID, case_id: UUID) -> HuntCase:
    case = db.execute(
        select(HuntCase).where(HuntCase.id == case_id, HuntCase.organization_id == org_id)
    ).scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Hunt case not found.")
    return case


@router.get("/cases/{case_id}/searches", response_model=list[InternalSearchResponse])
def list_case_internal_searches(
    case_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[InternalSearchResponse]:
    """List logged internal SIEM/EDR/Proxy/DNS searches for a hunt case."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _require_case(db, user.organization_id, case_id)

    rows = (
        db.execute(
            select(HuntInternalSearch)
            .where(
                HuntInternalSearch.organization_id == user.organization_id,
                HuntInternalSearch.hunt_case_id == case_id,
            )
            .order_by(HuntInternalSearch.executed_at.desc())
        )
        .scalars()
        .all()
    )
    return [_to_search_resp(r) for r in rows]


@router.post("/cases/{case_id}/searches", response_model=InternalSearchResponse, status_code=201)
def log_case_internal_search(
    case_id: UUID,
    payload: CreateInternalSearchRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> InternalSearchResponse:
    """Log an internal telemetry query executed for a hunt case."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _require_case(db, user.organization_id, case_id)

    entry = HuntInternalSearch(
        organization_id=user.organization_id,
        hunt_case_id=case_id,
        platform=payload.platform,
        query_text=payload.query_text.strip(),
        time_window=payload.time_window.strip() if payload.time_window else None,
        hit_count=payload.hit_count,
        finding_summary=payload.finding_summary.strip() if payload.finding_summary else None,
        executed_by_user_id=user.id,
        executed_at=datetime.now(UTC),
    )
    db.add(entry)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="hunt_search.logged",
        target_type="hunt_internal_search",
        target_id=str(entry.id),
        details={"case_id": str(case_id), "platform": entry.platform, "hits": entry.hit_count},
    )
    db.commit()
    db.refresh(entry)
    return _to_search_resp(entry)


@router.get("/cases/{case_id}/decision", response_model=CaseDecisionResponse)
def get_case_decision(
    case_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CaseDecisionResponse:
    """Fetch the structured verdict/decision for a hunt case."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _require_case(db, user.organization_id, case_id)

    dec = db.execute(
        select(HuntCaseDecision).where(
            HuntCaseDecision.organization_id == user.organization_id,
            HuntCaseDecision.hunt_case_id == case_id,
        )
    ).scalar_one_or_none()
    if dec is None:
        raise HTTPException(status_code=404, detail="Case decision not recorded yet.")
    return _to_decision_resp(dec)


@router.put("/cases/{case_id}/decision", response_model=CaseDecisionResponse)
def upsert_case_decision(
    case_id: UUID,
    payload: UpsertCaseDecisionRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CaseDecisionResponse:
    """Record or update the structured verdict & escalation decision for a hunt case."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    _require_case(db, user.organization_id, case_id)

    dec = db.execute(
        select(HuntCaseDecision).where(
            HuntCaseDecision.organization_id == user.organization_id,
            HuntCaseDecision.hunt_case_id == case_id,
        )
    ).scalar_one_or_none()

    now = datetime.now(UTC)
    if dec is None:
        dec = HuntCaseDecision(
            organization_id=user.organization_id,
            hunt_case_id=case_id,
            verdict=payload.verdict,
            confidence=payload.confidence,
            rationale=payload.rationale.strip(),
            recommended_actions=payload.recommended_actions,
            escalated_to_ir=payload.escalated_to_ir,
            decided_by_user_id=user.id,
            decided_at=now,
        )
        db.add(dec)
        db.flush()
    else:
        dec.verdict = payload.verdict
        dec.confidence = payload.confidence
        dec.rationale = payload.rationale.strip()
        dec.recommended_actions = payload.recommended_actions
        dec.escalated_to_ir = payload.escalated_to_ir
        dec.decided_by_user_id = user.id
        dec.decided_at = now

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="hunt_decision.recorded",
        target_type="hunt_case_decision",
        target_id=str(dec.id),
        details={"case_id": str(case_id), "verdict": dec.verdict},
    )
    db.commit()
    db.refresh(dec)
    return _to_decision_resp(dec)
