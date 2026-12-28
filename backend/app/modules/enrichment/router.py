from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.crypto_vault import CIPHERTEXT_PREFIX, decrypt_secret, mask_secret
from app.db.models import (
    IOC,
    EnrichmentProviderConfig,
    IOCEnrichmentRecord,
    IOCEnrichmentRun,
    User,
    UserSession,
    Vulnerability,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.enrichment.osint_search import (
    list_osint_engine_statuses,
    run_unified_osint_search,
)
from app.modules.enrichment.providers import PROVIDER_CATALOG
from app.modules.enrichment.registry import (
    build_health_summary,
    ensure_org_provider_catalog,
    serialize_provider_config,
)
from app.modules.enrichment.schemas import (
    AdapterResultResponse,
    EnrichIOCRequest,
    EnrichIOCResponse,
    EnrichmentRecordResponse,
    EnrichmentRunResponse,
    EnrichmentRunsListResponse,
    IOCEnrichmentDetailResponse,
    ProviderCatalogItem,
    ProviderCatalogResponse,
    ProviderConfigItem,
    ProviderConfigListResponse,
    ProviderHealthResponse,
    UpdateProviderConfigRequest,
    VulnerabilityEnrichResponse,
)
from app.modules.enrichment.service import (
    DATA_INTEGRITY_NOTICE,
    enrich_org_ioc,
    is_record_stale,
)
from app.modules.enrichment.shodan_service import lookup_shodan_indicator
from app.modules.enrichment.vuln_adapters import enrich_vulnerability_epss_and_kev
from app.modules.users.audit import record_audit_event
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
    cfg_rows = list(
        db.execute(
            select(EnrichmentProviderConfig).where(
                EnrichmentProviderConfig.organization_id == user.organization_id
            )
        )
        .scalars()
        .all()
    )
    cfg_map = {r.adapter_key: r for r in cfg_rows}
    run, pairs = enrich_org_ioc(
        db,
        ioc=ioc,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        providers=list(payload.providers) if payload.providers else None,
        force_refresh=payload.force_refresh,
        confirm_public_lookup=payload.confirm_public_lookup,
        enforce_privacy_gate=True,
        provider_configs=cfg_map,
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


@router.get("/catalog", response_model=ProviderConfigListResponse)
def get_provider_catalog(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProviderConfigListResponse:
    """List org provider adapter configs (idempotently seeding defaults; never exposes secrets)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = ensure_org_provider_catalog(db, user.organization_id)
    items = [ProviderConfigItem(**serialize_provider_config(r)) for r in rows]  # type: ignore[arg-type]
    return ProviderConfigListResponse(items=items, total=len(items))


@router.patch("/catalog/{adapter_key}", response_model=ProviderConfigItem)
def patch_provider_config(
    adapter_key: str,
    payload: UpdateProviderConfigRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProviderConfigItem:
    """Admin-only update for provider enablement, quotas, timeout, or env var reference name."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    cfg = db.execute(
        select(EnrichmentProviderConfig)
        .where(EnrichmentProviderConfig.organization_id == user.organization_id)
        .where(EnrichmentProviderConfig.adapter_key == adapter_key.strip().lower())
    ).scalar_one_or_none()
    if cfg is None:
        raise HTTPException(status_code=404, detail="Provider adapter not found.")

    if payload.secret_env_var_name is not None:
        cfg.secret_env_var_name = payload.secret_env_var_name
    if payload.is_enabled is True and cfg.auth_mode != "none":
        if not is_secret_configured(cfg.auth_mode, cfg.secret_env_var_name):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Cannot enable '{cfg.adapter_key}': server environment variable "
                    f"'{cfg.secret_env_var_name or 'UNSET'}' is not configured."
                ),
            )
    if payload.is_enabled is not None:
        cfg.is_enabled = payload.is_enabled
        if not payload.is_enabled:
            cfg.last_health_status = "disabled"
        elif cfg.last_health_status == "disabled":
            cfg.last_health_status = "unknown"
    if payload.timeout_seconds is not None:
        cfg.timeout_seconds = payload.timeout_seconds
    if payload.max_retries is not None:
        cfg.max_retries = payload.max_retries
    if payload.quota_per_minute is not None:
        cfg.quota_per_minute = payload.quota_per_minute
    if payload.quota_per_day is not None:
        cfg.quota_per_day = payload.quota_per_day
    if payload.requires_analyst_confirmation_for_confidential is not None:
        cfg.requires_analyst_confirmation_for_confidential = (
            payload.requires_analyst_confirmation_for_confidential
        )
    cfg.updated_by_user_id = user.id
    cfg.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="enrichment.provider_config_updated",
        target_type="enrichment_provider_config",
        target_id=cfg.adapter_key,
        details={
            "adapter_key": cfg.adapter_key,
            "is_enabled": bool(cfg.is_enabled),
            "timeout_seconds": int(cfg.timeout_seconds),
            "quota_per_day": cfg.quota_per_day,
            "secret_env_var_name": cfg.secret_env_var_name,
        },
    )
    db.commit()
    return ProviderConfigItem(**serialize_provider_config(cfg))  # type: ignore[arg-type]


@router.get("/health", response_model=ProviderHealthResponse)
def get_provider_health(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ProviderHealthResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = ensure_org_provider_catalog(db, user.organization_id)
    return ProviderHealthResponse(**build_health_summary(rows))  # type: ignore[arg-type]


@router.post(
    "/vulnerabilities/{vuln_id}/enrich",
    response_model=VulnerabilityEnrichResponse,
)
def enrich_vulnerability(
    vuln_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> VulnerabilityEnrichResponse:
    """Run enabled zero-key FIRST EPSS & CISA KEV adapters against a visible CVE."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    vuln = db.execute(
        select(Vulnerability)
        .where(Vulnerability.id == vuln_id)
        .where(
            or_(
                Vulnerability.organization_id.is_(None),
                Vulnerability.organization_id == user.organization_id,
            )
        )
    ).scalar_one_or_none()
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    results = enrich_vulnerability_epss_and_kev(
        db, vuln=vuln, org_id=user.organization_id, actor_user_id=user.id
    )
    return VulnerabilityEnrichResponse(
        vulnerability_id=str(vuln.id),
        cve_id=vuln.cve_id,
        epss_score=vuln.epss_score,
        epss_percentile=vuln.epss_percentile,
        epss_date=vuln.epss_date.isoformat() if vuln.epss_date else None,
        is_kev=bool(vuln.is_kev),
        kev_due_date=vuln.kev_due_date.isoformat() if vuln.kev_due_date else None,
        exploitation_status=vuln.exploitation_status,
        results=[
            AdapterResultResponse(
                adapter_key=r.adapter_key,
                lookup_target=r.lookup_target,
                status=r.status,
                summary=r.summary,
                normalized_data=dict(r.normalized_data),
                limitations=r.limitations,
                epistemic_label=r.epistemic_label,
                http_status=r.http_status,
                duration_ms=r.duration_ms,
            )
            for r in results
        ],
    )


class OsintSearchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(min_length=1, max_length=2048)
    providers: list[str] | None = Field(default=None, max_length=10)
    tlp: str = Field(default="tlp_amber", max_length=32)
    force_refresh: bool = False


@router.get("/osint-engines")
def get_osint_engines(
    _auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
) -> dict[str, object]:
    """List multi-engine OSINT adapter availability (never exposes API keys)."""
    return {"engines": list_osint_engine_statuses()}


@router.post("/osint-search")
def post_osint_search(
    payload: OsintSearchBody,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    """Run concurrent, OPSEC-gated, TTL-cached multi-engine OSINT search."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    try:
        out = run_unified_osint_search(
            org_id=user.organization_id,
            indicator=payload.indicator,
            providers=payload.providers,
            tlp=payload.tlp,
            force_refresh=payload.force_refresh,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="enrichment.osint_searched",
        target_type="osint_search",
        target_id=str(out["ioc_type"]),
        details={
            "ioc_type": out["ioc_type"],
            "defanged_value": out["defanged_value"],
            "tlp": out["tlp"],
            "opsec_blocked": out["opsec_blocked"],
            "force_refresh": payload.force_refresh,
            "engine_count": len(out["results"]),  # type: ignore[arg-type]
        },
    )
    db.commit()
    return out


class ShodanLookupBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(min_length=1, max_length=255)
    ioc_id: UUID | None = None
    allow_private: bool = False


@router.post("/shodan")
async def post_shodan_lookup(
    payload: ShodanLookupBody,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    """Run async SSRF-guarded Shodan host/DNS lookup and optionally persist under FORCE RLS."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    try:
        out = await lookup_shodan_indicator(
            indicator=payload.indicator,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            ioc_id=payload.ioc_id,
            db=db,
            allow_private=payload.allow_private,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="enrichment.shodan_lookup",
        target_type="shodan_lookup",
        target_id=str(out["indicator_type"]),
        details={
            "indicator_type": out["indicator_type"],
            "status": out["status"],
            "http_status": out["http_status"],
            "persisted": out["record_id"] is not None,
        },
    )
    db.commit()
    return out


_OPTIONAL_INTEGRATIONS: tuple[tuple[str, str, str, int], ...] = (
    ("malwarebazaar", "MalwareBazaar (abuse.ch)", "ABUSECH_AUTH_KEY", 86400),
    ("virustotal", "VirusTotal v3", "VT_API_KEY", 86400),
    ("greynoise", "GreyNoise Community", "GREYNOISE_API_KEY", 86400),
    ("abuseipdb", "AbuseIPDB v2", "ABUSEIPDB_API_KEY", 86400),
)


@router.get("/integrations-status")
def get_integrations_status(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
) -> dict[str, object]:
    """Return masked status and TTL metadata for optional enrichment integrations."""
    _sess, _user = auth
    providers: list[dict[str, object]] = []
    for provider_id, name, env_var, ttl_seconds in _OPTIONAL_INTEGRATIONS:
        raw_value = os.getenv(env_var, "").strip()
        encrypted = raw_value.startswith(CIPHERTEXT_PREFIX)
        masked: str | None = None
        if raw_value:
            if encrypted:
                try:
                    masked = mask_secret(decrypt_secret(raw_value))
                except ValueError:
                    masked = "****enc"
            else:
                masked = mask_secret(raw_value)
        providers.append(
            {
                "id": provider_id,
                "name": name,
                "env_var_name": env_var,
                "configured": bool(raw_value),
                "encrypted": encrypted,
                "masked_key": masked,
                "cache_ttl_seconds": ttl_seconds,
                "offline_fallback": True,
            }
        )
    return {
        "providers": providers,
        "total": len(providers),
        "configured_count": sum(1 for p in providers if p["configured"]),
        "cache_ttl_seconds": 86400,
        "offline_fallback": True,
    }
