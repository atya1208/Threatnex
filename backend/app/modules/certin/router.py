from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import CertInAdvisory, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.certin.schemas import (
    AdvisorySeverity,
    AdvisoryType,
    CertInAdvisoryListResponse,
    CertInAdvisoryResponse,
    CertInSeverityCounts,
    CertInSyncResponse,
    CreateCertInAdvisoryRequest,
    TriageStatus,
    UpdateCertInAdvisoryRequest,
)
from app.modules.certin.service import sync_certin_from_ingested_items
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, Role, require_permission

router = APIRouter(prefix="/certin/advisories", tags=["CERT-In Advisory Center"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_response(adv: CertInAdvisory) -> CertInAdvisoryResponse:
    return CertInAdvisoryResponse(
        id=str(adv.id),
        organization_id=str(adv.organization_id) if adv.organization_id else None,
        scope="shared" if adv.organization_id is None else "org",
        source_id=str(adv.source_id) if adv.source_id else None,
        intelligence_item_id=str(adv.intelligence_item_id) if adv.intelligence_item_id else None,
        advisory_id=adv.advisory_id,
        advisory_type=adv.advisory_type,  # type: ignore[arg-type]
        severity=adv.severity,  # type: ignore[arg-type]
        title=adv.title,
        summary=adv.summary,
        affected_software=list(adv.affected_software or []),
        cve_ids=list(adv.cve_ids or []),
        original_url=adv.original_url,
        published_at=adv.published_at.isoformat() if adv.published_at else None,
        collected_at=adv.collected_at.isoformat(),
        epistemic_label=adv.epistemic_label,
        triage_status=adv.triage_status,  # type: ignore[arg-type]
        created_by_user_id=str(adv.created_by_user_id) if adv.created_by_user_id else None,
        created_at=adv.created_at.isoformat(),
        updated_at=adv.updated_at.isoformat(),
    )


@router.get("", response_model=CertInAdvisoryListResponse)
def list_advisories(
    severity: AdvisorySeverity | None = Query(default=None),  # noqa: B008
    advisory_type: AdvisoryType | None = Query(default=None),  # noqa: B008
    triage_status: TriageStatus | None = Query(default=None),  # noqa: B008
    cve_id: str | None = Query(default=None, max_length=32),  # noqa: B008
    search: str | None = Query(default=None, max_length=120),  # noqa: B008
    date_from: datetime | None = Query(default=None),  # noqa: B008
    date_to: datetime | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CertInAdvisoryListResponse:
    if date_from is not None and date_to is not None and date_from > date_to:
        raise HTTPException(status_code=400, detail="date_from must not be later than date_to.")

    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    scope_cond = or_(
        CertInAdvisory.organization_id.is_(None),
        CertInAdvisory.organization_id == user.organization_id,
    )
    conditions = [scope_cond]
    if severity is not None:
        conditions.append(CertInAdvisory.severity == severity)
    if advisory_type is not None:
        conditions.append(CertInAdvisory.advisory_type == advisory_type)
    if triage_status is not None:
        conditions.append(CertInAdvisory.triage_status == triage_status)
    if cve_id is not None and cve_id.strip():
        needle = f"%{cve_id.strip().upper()}%"
        conditions.append(func.upper(cast(CertInAdvisory.cve_ids, String)).like(needle))
    if search is not None and search.strip():
        pattern = f"%{search.strip().lower()}%"
        conditions.append(
            or_(
                func.lower(CertInAdvisory.advisory_id).like(pattern),
                func.lower(CertInAdvisory.title).like(pattern),
                func.lower(func.coalesce(CertInAdvisory.summary, "")).like(pattern),
            )
        )
    if date_from is not None:
        conditions.append(CertInAdvisory.published_at >= date_from)
    if date_to is not None:
        conditions.append(CertInAdvisory.published_at <= date_to)

    total = int(
        db.execute(select(func.count(CertInAdvisory.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(CertInAdvisory)
            .where(*conditions)
            .order_by(
                CertInAdvisory.published_at.desc().nulls_last(),
                CertInAdvisory.collected_at.desc(),
                CertInAdvisory.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )

    sev_rows = db.execute(
        select(CertInAdvisory.severity, func.count(CertInAdvisory.id))
        .where(scope_cond)
        .group_by(CertInAdvisory.severity)
    ).all()
    counts_map = {str(sev): int(cnt) for sev, cnt in sev_rows}
    sev_counts = CertInSeverityCounts(
        critical=counts_map.get("critical", 0),
        high=counts_map.get("high", 0),
        medium=counts_map.get("medium", 0),
        low=counts_map.get("low", 0),
        info=counts_map.get("info", 0),
        unknown=counts_map.get("unknown", 0),
    )

    return CertInAdvisoryListResponse(
        items=[_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        severity_counts=sev_counts,
    )


@router.get("/{advisory_pk}", response_model=CertInAdvisoryResponse)
def get_advisory(
    advisory_pk: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CertInAdvisoryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    adv = db.execute(
        select(CertInAdvisory).where(
            CertInAdvisory.id == advisory_pk,
            or_(
                CertInAdvisory.organization_id.is_(None),
                CertInAdvisory.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if adv is None:
        raise HTTPException(status_code=404, detail="CERT-In advisory not found.")
    return _to_response(adv)


@router.post("/sync-from-items", response_model=CertInSyncResponse)
def sync_advisories(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CertInSyncResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    scanned, created, skipped = sync_certin_from_ingested_items(
        db,
        actor_user_id=user.id,
        actor_org_id=user.organization_id,
        is_admin=user.role == Role.ADMIN.value,
    )
    return CertInSyncResponse(
        scanned_items=scanned,
        created=created,
        skipped_existing=skipped,
    )


@router.post("", response_model=CertInAdvisoryResponse, status_code=201)
def create_advisory(
    payload: CreateCertInAdvisoryRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CertInAdvisoryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    if payload.scope == "shared" and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to create shared CERT-In advisories.",
        )
    _bind_context(db, user)

    target_org_id = None if payload.scope == "shared" else user.organization_id
    adv = CertInAdvisory(
        organization_id=target_org_id,
        advisory_id=payload.advisory_id,
        advisory_type=payload.advisory_type,
        severity=payload.severity,
        title=payload.title,
        summary=payload.summary,
        affected_software=payload.affected_software,
        cve_ids=payload.cve_ids,
        original_url=payload.original_url,
        published_at=payload.published_at,
        epistemic_label="source_claim",
        triage_status=payload.triage_status,
        created_by_user_id=user.id,
    )
    db.add(adv)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A CERT-In advisory with this ID already exists in the selected scope.",
        ) from None

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="certin.advisory_created",
        target_type="certin_advisory",
        target_id=str(adv.id),
        details={
            "advisory_id": adv.advisory_id,
            "severity": adv.severity,
            "scope": payload.scope,
        },
    )
    db.commit()
    db.refresh(adv)
    return _to_response(adv)


@router.patch("/{advisory_pk}", response_model=CertInAdvisoryResponse)
def update_advisory(
    advisory_pk: UUID,
    payload: UpdateCertInAdvisoryRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> CertInAdvisoryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    adv = db.execute(
        select(CertInAdvisory).where(
            CertInAdvisory.id == advisory_pk,
            or_(
                CertInAdvisory.organization_id.is_(None),
                CertInAdvisory.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if adv is None:
        raise HTTPException(status_code=404, detail="CERT-In advisory not found.")
    if adv.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(
            status_code=403,
            detail="Admin role required to update shared CERT-In advisories.",
        )

    changed: dict[str, object] = {}
    for field in ("triage_status", "severity", "affected_software", "summary"):
        val = getattr(payload, field)
        if field in payload.model_fields_set and getattr(adv, field) != val:
            setattr(adv, field, val)
            changed[field] = val

    if changed:
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="certin.advisory_updated",
            target_type="certin_advisory",
            target_id=str(adv.id),
            details=changed,
        )
    db.commit()
    db.refresh(adv)
    return _to_response(adv)
