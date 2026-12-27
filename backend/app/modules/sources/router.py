from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import IntelligenceSource, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session, get_current_session
from app.modules.sources.presets import OSINT_PIVOT_CATALOG, PUBLIC_SOURCE_PRESETS
from app.modules.sources.schemas import (
    CreateSourceRequest,
    SchedulerHealthResponse,
    SeedPresetsResponse,
    SourceCategory,
    SourceListResponse,
    SourceResponse,
    SourceStatus,
    SourceType,
    UpdateSourceRequest,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, Role, require_permission

router = APIRouter(prefix="/sources", tags=["Intelligence Sources"])


def _to_response(src: IntelligenceSource) -> SourceResponse:
    return SourceResponse(
        id=str(src.id),
        organization_id=str(src.organization_id) if src.organization_id else None,
        scope="shared" if src.organization_id is None else "org",
        name=src.name,
        url=src.url,
        source_type=src.source_type,  # type: ignore[arg-type]
        category=src.category,  # type: ignore[arg-type]
        region=src.region,
        is_enabled=src.is_enabled,
        poll_interval_minutes=src.poll_interval_minutes,
        reliability_tier=src.reliability_tier,  # type: ignore[arg-type]
        reliability_notes=src.reliability_notes,
        last_fetched_at=src.last_fetched_at.isoformat() if src.last_fetched_at else None,
        last_status=src.last_status,  # type: ignore[arg-type]
        last_error=src.last_error,
        consecutive_failures=int(getattr(src, "consecutive_failures", 0) or 0),
        next_retry_at=(
            src.next_retry_at.isoformat() if getattr(src, "next_retry_at", None) else None
        ),
        is_backing_off=bool(
            getattr(src, "next_retry_at", None) is not None
            and datetime.now(UTC)
            < (
                src.next_retry_at
                if src.next_retry_at.tzinfo is not None
                else src.next_retry_at.replace(tzinfo=UTC)
            )
        ),
        adapter_key=getattr(src, "adapter_key", None),
        auth_mode=getattr(src, "auth_mode", None) or "none",
        secret_env_var_name=getattr(src, "secret_env_var_name", None),
        terms_url=getattr(src, "terms_url", None),
        attribution_notice=getattr(src, "attribution_notice", None),
        quota_per_minute=getattr(src, "quota_per_minute", None),
        quota_per_day=getattr(src, "quota_per_day", None),
        privacy_classification=getattr(src, "privacy_classification", None) or "public_feed",
        last_health_status=getattr(src, "last_health_status", None) or "unknown",
        last_health_checked_at=(
            src.last_health_checked_at.isoformat()
            if getattr(src, "last_health_checked_at", None)
            else None
        ),
        created_by_user_id=str(src.created_by_user_id) if src.created_by_user_id else None,
        created_at=src.created_at.isoformat(),
        updated_at=src.updated_at.isoformat(),
    )


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


@router.get("/scheduler-health", response_model=SchedulerHealthResponse)
def get_scheduler_health(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SchedulerHealthResponse:
    """Return compact scheduler backoff health summary for org + shared sources."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    now = datetime.now(UTC)
    rows = list(
        db.execute(
            select(IntelligenceSource).where(
                or_(
                    IntelligenceSource.organization_id.is_(None),
                    IntelligenceSource.organization_id == user.organization_id,
                ),
                IntelligenceSource.is_enabled.is_(True),
            )
        )
        .scalars()
        .all()
    )
    retries: list[datetime] = []
    max_fail = 0
    backoff_cnt = 0
    for s in rows:
        cf = int(getattr(s, "consecutive_failures", 0) or 0)
        if cf > max_fail:
            max_fail = cf
        nxt = getattr(s, "next_retry_at", None)
        if nxt is not None:
            nxt_utc = nxt if nxt.tzinfo is not None else nxt.replace(tzinfo=UTC)
            if now < nxt_utc:
                backoff_cnt += 1
                retries.append(nxt_utc)
    return SchedulerHealthResponse(
        total_active_sources=len(rows),
        backing_off_count=backoff_cnt,
        max_consecutive_failures=max_fail,
        next_earliest_retry_at=min(retries).isoformat() if retries else None,
    )


@router.get("", response_model=SourceListResponse)
def list_sources(
    category: SourceCategory | None = Query(default=None),  # noqa: B008
    source_type: SourceType | None = Query(default=None),  # noqa: B008
    region: str | None = Query(default=None, max_length=64),  # noqa: B008
    last_status: SourceStatus | None = Query(default=None),  # noqa: B008
    is_enabled: bool | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=100, ge=1, le=100),  # noqa: B008
    offset: int = Query(default=0, ge=0),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SourceListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    conditions = [
        or_(
            IntelligenceSource.organization_id.is_(None),
            IntelligenceSource.organization_id == user.organization_id,
        )
    ]
    if category is not None:
        conditions.append(IntelligenceSource.category == category)
    if source_type is not None:
        conditions.append(IntelligenceSource.source_type == source_type)
    if region is not None and region.strip():
        conditions.append(IntelligenceSource.region == region.strip().lower())
    if last_status is not None:
        conditions.append(IntelligenceSource.last_status == last_status)
    if is_enabled is not None:
        conditions.append(IntelligenceSource.is_enabled.is_(is_enabled))

    total = int(
        db.execute(select(func.count(IntelligenceSource.id)).where(*conditions)).scalar_one() or 0
    )
    rows = list(
        db.execute(
            select(IntelligenceSource)
            .where(*conditions)
            .order_by(IntelligenceSource.name.asc(), IntelligenceSource.id.asc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return SourceListResponse(
        items=[_to_response(s) for s in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/osint-pivots")
def list_osint_pivots(
    artifact_type: str | None = Query(default=None, max_length=32),
    auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
) -> dict[str, object]:
    """Return zero-budget OSINT pivot launcher templates (read-only, TLP-aware)."""
    _sess, _user = auth
    normalized = artifact_type.strip().lower() if artifact_type else None
    items = [
        {
            "name": tool["name"],
            "category": tool["category"],
            "url_template": tool["url_template"],
            "artifact_types": list(tool["artifact_types"]),
            "confidence_tier": tool["confidence_tier"],
            "free_tier_notes": tool["free_tier_notes"],
        }
        for tool in OSINT_PIVOT_CATALOG
        if not normalized or normalized in tool["artifact_types"]
    ]
    return {
        "tlp_warning": (
            "External OSINT portals are third-party services. "
            "Do not submit TLP:RED or sensitive internal artifacts."
        ),
        "artifact_type": normalized,
        "total": len(items),
        "items": items,
    }


_VERIFIED_REPAIR_URLS: dict[str, tuple[str, str]] = {
    "microsoft security blog": (
        "https://www.microsoft.com/en-us/security/blog/feed/",
        "rss",
    ),
    "securityweek": ("https://feeds.feedburner.com/securityweek", "rss"),
    "security affairs": ("https://securityaffairs.com/feed", "rss"),
    "rapid7": ("https://www.rapid7.com/blog/rss/", "rss"),
    "rapid7 blog": ("https://www.rapid7.com/blog/rss/", "rss"),
    "eset research": ("https://www.welivesecurity.com/en/rss/feed/", "rss"),
    "google threat intelligence / mandiant blog": (
        "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/",
        "rss",
    ),
    "cybersecurity news": ("https://cybersecuritynews.com/feed/", "rss"),
    "hendry adrian cyber news": ("https://cyber.hendryaadrian.com/feed/", "rss"),
    "bleepingcomputer": ("https://www.bleepingcomputer.com/feed/", "rss"),
    "the hacker news": ("https://feeds.feedburner.com/TheHackersNews", "rss"),
    "dark reading": ("https://www.darkreading.com/rss.xml", "rss"),
    "cisco talos": ("https://blog.talosintelligence.com/rss/", "rss"),
    "unit 42": ("https://unit42.paloaltonetworks.com/feed/", "rss"),
    "palo alto unit 42": ("https://unit42.paloaltonetworks.com/feed/", "rss"),
    "cisa advisories": ("https://www.cisa.gov/cybersecurity-advisories/all.xml", "rss"),
    "cisa advisories & kev": ("https://www.cisa.gov/cybersecurity-advisories/all.xml", "rss"),
    "pib": ("https://pib.gov.in/RssMain.aspx?ModId=6&Lang=1&Regid=3", "rss"),
    "rbi": ("https://www.rbi.org.in/notifications_rss.xml", "rss"),
}

_DISABLE_BY_DEFAULT_NAMES: frozenset[str] = frozenset(
    {
        "malwarebazaar",
        "alienvault otx",
        "greynoise community",
        "cve.org",
        "abuse.ch",
        "censys blog",
        "cyware news",
        "cisa advisories & kev",
        "eset research",
        "google threat intelligence / mandiant blog",
        "hendry adrian cyber news",
        "nciipc",
        "qpulse",
        "netsecops",
    }
)


@router.post("/repair-catalog")
def repair_catalog_sources(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, int]:
    """Reconcile existing DB source URLs against verified presets and disable broken RSS."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    preset_by_name = {
        p["name"].strip().lower(): (p["url"], p["source_type"]) for p in PUBLIC_SOURCE_PRESETS
    }
    rows = list(
        db.execute(
            select(IntelligenceSource).where(
                or_(
                    IntelligenceSource.organization_id.is_(None),
                    IntelligenceSource.organization_id == user.organization_id,
                )
            )
        )
        .scalars()
        .all()
    )

    updated = 0
    activated = 0
    disabled = 0
    for src in rows:
        key = src.name.strip().lower()
        target = _VERIFIED_REPAIR_URLS.get(key) or preset_by_name.get(key)
        if target is not None:
            new_url, new_type = target
            if src.url != new_url or src.source_type != new_type:
                src.url = new_url
                src.source_type = new_type
                updated += 1
        if key in _DISABLE_BY_DEFAULT_NAMES or src.source_type == "manual":
            if src.is_enabled:
                src.is_enabled = False
                disabled += 1
        elif src.source_type in {"rss", "atom", "json_api", "advisory_feed"} and not src.is_enabled:
            src.is_enabled = True
            activated += 1

    db.commit()
    return {
        "checked": len(rows),
        "updated_urls": updated,
        "activated_count": activated,
        "disabled_count": disabled,
    }


@router.post("/presets/seed", response_model=SeedPresetsResponse)
def seed_public_presets(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SeedPresetsResponse:
    """Idempotently register curated free public sources (admin-only, never_fetched)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    created = 0
    skipped = 0
    for preset in PUBLIC_SOURCE_PRESETS:
        existing = db.execute(
            select(IntelligenceSource.id).where(
                IntelligenceSource.organization_id.is_(None),
                func.lower(IntelligenceSource.url) == preset["url"].lower(),
            )
        ).scalar_one_or_none()
        if existing is not None:
            skipped += 1
            continue

        src = IntelligenceSource(
            organization_id=None,
            name=preset["name"],
            url=preset["url"],
            source_type=preset["source_type"],
            category=preset["category"],
            region=preset["region"],
            is_enabled=True,
            poll_interval_minutes=preset["poll_interval_minutes"],
            reliability_tier=preset["reliability_tier"],
            reliability_notes=preset["reliability_notes"],
            last_status="never_fetched",
            created_by_user_id=user.id,
        )
        db.add(src)
        db.flush()
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="source.created",
            target_type="intelligence_source",
            target_id=str(src.id),
            details={"name": src.name, "scope": "shared", "preset": True},
        )
        created += 1

    db.commit()
    return SeedPresetsResponse(
        created=created,
        skipped_existing=skipped,
        total_presets=len(PUBLIC_SOURCE_PRESETS),
    )


@router.post("", response_model=SourceResponse, status_code=201)
def create_source(
    payload: CreateSourceRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SourceResponse:
    _sess, user = auth
    assert user.organization_id is not None
    if payload.scope == "shared" and user.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Admin role required to create shared sources.")
    _bind_context(db, user)

    target_org_id = None if payload.scope == "shared" else user.organization_id
    src = IntelligenceSource(
        organization_id=target_org_id,
        name=payload.name,
        url=payload.url,
        source_type=payload.source_type,
        category=payload.category,
        region=payload.region,
        is_enabled=payload.is_enabled,
        poll_interval_minutes=payload.poll_interval_minutes,
        reliability_tier=payload.reliability_tier,
        reliability_notes=payload.reliability_notes,
        last_status="never_fetched",
        created_by_user_id=user.id,
    )
    db.add(src)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A source with this URL already exists in the selected scope.",
        ) from None

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="source.created",
        target_type="intelligence_source",
        target_id=str(src.id),
        details={
            "name": src.name,
            "scope": payload.scope,
            "category": src.category,
            "source_type": src.source_type,
        },
    )
    db.commit()
    db.refresh(src)
    return _to_response(src)


@router.patch("/{source_id}", response_model=SourceResponse)
def update_source(
    source_id: UUID,
    payload: UpdateSourceRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SourceResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    src = db.execute(
        select(IntelligenceSource).where(
            IntelligenceSource.id == source_id,
            or_(
                IntelligenceSource.organization_id.is_(None),
                IntelligenceSource.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if src is None:
        raise HTTPException(status_code=404, detail="Source not found.")
    if src.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Admin role required to modify shared sources.")

    changed: dict[str, object] = {}
    for field in (
        "name",
        "url",
        "source_type",
        "category",
        "region",
        "is_enabled",
        "poll_interval_minutes",
        "reliability_tier",
        "reliability_notes",
    ):
        val = getattr(payload, field)
        if field in payload.model_fields_set and getattr(src, field) != val:
            setattr(src, field, val)
            changed[field] = val

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A source with this URL already exists in the selected scope.",
        ) from None

    if changed:
        action = "source.toggled" if set(changed.keys()) == {"is_enabled"} else "source.updated"
        record_audit_event(
            db,
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action=action,
            target_type="intelligence_source",
            target_id=str(src.id),
            details=changed,
        )
    db.commit()
    db.refresh(src)
    return _to_response(src)


@router.delete("/{source_id}", status_code=204)
def delete_source(
    source_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    src = db.execute(
        select(IntelligenceSource).where(
            IntelligenceSource.id == source_id,
            or_(
                IntelligenceSource.organization_id.is_(None),
                IntelligenceSource.organization_id == user.organization_id,
            ),
        )
    ).scalar_one_or_none()
    if src is None:
        raise HTTPException(status_code=404, detail="Source not found.")
    if src.organization_id is None and user.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Admin role required to delete shared sources.")

    name = src.name
    scope = "shared" if src.organization_id is None else "org"
    db.delete(src)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="source.deleted",
        target_type="intelligence_source",
        target_id=str(source_id),
        details={"name": name, "scope": scope},
    )
    db.commit()
    return Response(status_code=204)
