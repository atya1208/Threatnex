from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import IOC, IOCEnrichmentRecord, IOCEnrichmentRun, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.providers import PROVIDER_CATALOG
from app.modules.enrichment.schemas import (
    EnrichIOCRequest,
    EnrichIOCResponse,
    EnrichmentRecordResponse,
    EnrichmentRunResponse,
    EnrichmentRunsListResponse,
    IOCEnrichmentDetailResponse,
    ProviderCatalogItem,
    ProviderCatalogResponse,
)
from app.modules.enrichment.service import (
    DATA_INTEGRITY_NOTICE,
    enrich_org_ioc,
    is_record_stale,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/enrichment", tags=["IOC Enrichment Engine"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _to_record_response(
    row: IOCEnrichmentRecord,
    *,
    served_from_cache: bool = False,
    now: datetime | None = None,
) -> EnrichmentRecordResponse:
    return EnrichmentRecordResponse(
        id=str(row.id),
        ioc_id=str(row.ioc_id),
        provider=row.provider,  # type: ignore[arg-type]
        lookup_target=row.lookup_target,
        status=row.status,  # type: ignore[arg-type]
        summary=row.summary,
        normalized_data=dict(row.normalized_data or {}),
        limitations=row.limitations,
        epistemic_label=row.epistemic_label,
        http_status=row.http_status,
        duration_ms=int(row.duration_ms),
        queried_at=row.queried_at.isoformat(),
        expires_at=row.expires_at.isoformat() if row.expires_at else None,
        is_stale=is_record_stale(row, now=now),
        served_from_cache=served_from_cache,
    )


def _to_run_response(
    run: IOCEnrichmentRun,
    *,
    ioc_type: str | None = None,
    ioc_defanged_value: str | None = None,
) -> EnrichmentRunResponse:
    return EnrichmentRunResponse(
        id=str(run.id),
        ioc_id=str(run.ioc_id),
        ioc_type=ioc_type,
        ioc_defanged_value=ioc_defanged_value,
        providers_requested=list(run.providers_requested or []),
        status=run.status,  # type: ignore[arg-type]
        succeeded_count=int(run.succeeded_count),
        no_data_count=int(run.no_data_count),
        unsupported_count=int(run.unsupported_count),
        failed_count=int(run.failed_count),
        duration_ms=int(run.duration_ms),
        started_at=run.started_at.isoformat(),
        finished_at=run.finished_at.isoformat() if run.finished_at else None,
    )


def _get_org_ioc(db: Session, org_id: UUID, ioc_id: UUID) -> IOC:
    row = db.execute(
        select(IOC).where(IOC.id == ioc_id).where(IOC.organization_id == org_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found in your organization.",
        )
    return row


@router.get("/providers", response_model=ProviderCatalogResponse)
def list_enrichment_providers(
    _auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
) -> ProviderCatalogResponse:
    """Return configured free zero-key passive enrichment providers and limitations."""
    return ProviderCatalogResponse(
        providers=[
            ProviderCatalogItem(
                id=spec.id,  # type: ignore[arg-type]
                display_name=spec.display_name,
                supported_ioc_types=list(spec.supported_ioc_types),
                opsec_mode=spec.opsec_mode,
                ttl_hours=spec.ttl_hours,
                zero_key=spec.zero_key,
                endpoint_hint=spec.endpoint_hint,
                limitations=spec.limitations,
            )
            for spec in PROVIDER_CATALOG
        ]
    )


@router.post("/iocs/{ioc_id}", response_model=EnrichIOCResponse)
def enrich_ioc(
    ioc_id: UUID,
    payload: EnrichIOCRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EnrichIOCResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc = _get_org_ioc(db, user.organization_id, ioc_id)
    run, pairs = enrich_org_ioc(
        db,
        ioc=ioc,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        providers=list(payload.providers) if payload.providers else None,
        force_refresh=payload.force_refresh,
    )
    now = datetime.now(UTC)
    results = [_to_record_response(rec, served_from_cache=cached, now=now) for rec, cached in pairs]
    has_unavail = any(r.status != "ok" for r in results)
    return EnrichIOCResponse(
        ioc_id=str(ioc.id),
        ioc_type=ioc.ioc_type,
        defanged_value=ioc.defanged_value,
        run=_to_run_response(run, ioc_type=ioc.ioc_type, ioc_defanged_value=ioc.defanged_value),
        results=results,
        has_unavailable_data=has_unavail,
        data_integrity_notice=DATA_INTEGRITY_NOTICE if has_unavail else None,
    )


@router.get("/iocs/{ioc_id}", response_model=IOCEnrichmentDetailResponse)
def get_ioc_enrichment(
    ioc_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> IOCEnrichmentDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    ioc = _get_org_ioc(db, user.organization_id, ioc_id)
    rows = list(
        db.execute(
            select(IOCEnrichmentRecord)
            .where(IOCEnrichmentRecord.organization_id == user.organization_id)
            .where(IOCEnrichmentRecord.ioc_id == ioc.id)
            .order_by(IOCEnrichmentRecord.queried_at.desc(), IOCEnrichmentRecord.id.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    now = datetime.now(UTC)
    latest_map: dict[str, IOCEnrichmentRecord] = {}
    for row in rows:
        if row.provider not in latest_map:
            latest_map[row.provider] = row
    latest = [_to_record_response(r, now=now) for r in latest_map.values()]
    history = [_to_record_response(r, now=now) for r in rows[:30]]
    has_unavail = any(r.status != "ok" for r in latest)
    return IOCEnrichmentDetailResponse(
        ioc_id=str(ioc.id),
        ioc_type=ioc.ioc_type,
        defanged_value=ioc.defanged_value,
        latest_by_provider=latest,
        history=history,
        has_unavailable_data=has_unavail,
        data_integrity_notice=DATA_INTEGRITY_NOTICE if has_unavail else None,
    )


@router.get("/runs", response_model=EnrichmentRunsListResponse)
def list_enrichment_runs(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> EnrichmentRunsListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    total = int(
        db.execute(
            select(func.count(IOCEnrichmentRun.id)).where(
                IOCEnrichmentRun.organization_id == user.organization_id
            )
        ).scalar_one()
        or 0
    )
    runs = list(
        db.execute(
            select(IOCEnrichmentRun)
            .where(IOCEnrichmentRun.organization_id == user.organization_id)
            .order_by(IOCEnrichmentRun.started_at.desc(), IOCEnrichmentRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    ioc_ids = {r.ioc_id for r in runs}
    ioc_map: dict[UUID, IOC] = {}
    if ioc_ids:
        iocs = list(
            db.execute(
                select(IOC)
                .where(IOC.organization_id == user.organization_id)
                .where(IOC.id.in_(ioc_ids))
            )
            .scalars()
            .all()
        )
        ioc_map = {item.id: item for item in iocs}

    return EnrichmentRunsListResponse(
        items=[
            _to_run_response(
                run,
                ioc_type=ioc_map[run.ioc_id].ioc_type if run.ioc_id in ioc_map else None,
                ioc_defanged_value=(
                    ioc_map[run.ioc_id].defanged_value if run.ioc_id in ioc_map else None
                ),
            )
            for run in runs
        ],
        total=total,
        limit=limit,
        offset=offset,
    )
