from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    EntityCorrelation,
    MalwareFamily,
    StixExchangeRun,
    TaxiiConnection,
    ThreatActor,
    ThreatReport,
    User,
    Vulnerability,
)
from app.modules.stix_taxii.schemas import (
    StixExportRequest,
    TaxiiConnectionCreateRequest,
    TaxiiConnectionUpdateRequest,
)
from app.modules.stix_taxii.stix_codec import (
    _slugify,
    extract_cve_from_stix,
    normalize_stix_indicator,
    serialize_bundle,
    validate_stix_bundle,
)
from app.modules.stix_taxii.taxii_client import (
    TaxiiClientError,
    poll_taxii_collection,
    validate_taxii_url,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record

_RED_TLP_VALUES = {"tlp_red", "tlp:red", "red"}
_AMBER_TLP_VALUES = {
    "tlp_amber",
    "tlp:amber",
    "amber",
    "tlp_amber_strict",
    "tlp:amber+strict",
    "amber+strict",
    "amber_strict",
}


def _row_tlp(row: Any) -> str:
    raw = getattr(row, "classification", None) or getattr(row, "tlp_level", None) or ""
    return str(raw).strip().lower()


def _filter_export_rows(
    db: Session,
    rows: list[Any],
    *,
    org_id: UUID,
    entity_type: str,
    user: User | None,
    include_amber: bool,
) -> tuple[list[Any], int, int]:
    kept: list[Any] = []
    excluded_tlp = 0
    excluded_vis = 0
    for row in rows:
        tlp = _row_tlp(row)
        if tlp in _RED_TLP_VALUES:
            excluded_tlp += 1
            continue
        if tlp in _AMBER_TLP_VALUES and not include_amber:
            excluded_tlp += 1
            continue
        if user is not None:
            row_org = getattr(row, "organization_id", None)
            if row_org is not None:
                owner_id = (
                    getattr(row, "owner_user_id", None)
                    or getattr(row, "author_user_id", None)
                    or getattr(row, "created_by_user_id", None)
                )
                visibility = str(getattr(row, "visibility", None) or "org_wide")
                if not can_access_record(
                    db,
                    user,
                    organization_id=org_id,
                    entity_type=entity_type,
                    entity_id=row.id,
                    owner_user_id=owner_id,
                    visibility=visibility,
                    require_edit=False,
                ):
                    excluded_vis += 1
                    continue
        kept.append(row)
    return kept, excluded_tlp, excluded_vis


def export_stix_bundle(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: StixExportRequest,
    user: User | None = None,
) -> tuple[dict[str, Any], StixExchangeRun, int, int]:
    if getattr(payload, "include_red", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TLP:RED records are hard-blocked from STIX 2.1 export.",
        )

    types = set(payload.entity_types)
    lim = payload.limit_per_type
    include_amber = bool(getattr(payload, "include_amber", False))

    raw_iocs = (
        list(
            db.execute(select(IOC).where(IOC.organization_id == org_id).limit(lim)).scalars().all()
        )
        if "indicator" in types
        else []
    )
    raw_actors = (
        list(
            db.execute(
                select(ThreatActor)
                .where(
                    or_(
                        ThreatActor.organization_id.is_(None), ThreatActor.organization_id == org_id
                    )
                )
                .limit(lim)
            )
            .scalars()
            .all()
        )
        if "threat-actor" in types
        else []
    )
    raw_malware = (
        list(
            db.execute(
                select(MalwareFamily)
                .where(
                    or_(
                        MalwareFamily.organization_id.is_(None),
                        MalwareFamily.organization_id == org_id,
                    )
                )
                .limit(lim)
            )
            .scalars()
            .all()
        )
        if "malware" in types
        else []
    )
    raw_campaigns = (
        list(
            db.execute(
                select(Campaign)
                .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
                .limit(lim)
            )
            .scalars()
            .all()
        )
        if "campaign" in types
        else []
    )
    raw_vulns = (
        list(
            db.execute(
                select(Vulnerability)
                .where(
                    or_(
                        Vulnerability.organization_id.is_(None),
                        Vulnerability.organization_id == org_id,
                    )
                )
                .limit(lim)
            )
            .scalars()
            .all()
        )
        if "vulnerability" in types
        else []
    )
    raw_corrs = (
        list(
            db.execute(
                select(EntityCorrelation)
                .where(
                    or_(
                        EntityCorrelation.organization_id.is_(None),
                        EntityCorrelation.organization_id == org_id,
                    )
                )
                .limit(lim)
            )
            .scalars()
            .all()
        )
        if "relationship" in types
        else []
    )
    raw_reports = (
        list(
            db.execute(
                select(ThreatReport).where(ThreatReport.organization_id == org_id).limit(lim)
            )
            .scalars()
            .all()
        )
        if "report" in types
        else []
    )

    excluded_tlp = 0
    excluded_vis = 0

    def _apply(rows: list[Any], entity_type: str) -> list[Any]:
        nonlocal excluded_tlp, excluded_vis
        kept, t_cnt, v_cnt = _filter_export_rows(
            db,
            rows,
            org_id=org_id,
            entity_type=entity_type,
            user=user,
            include_amber=include_amber,
        )
        excluded_tlp += t_cnt
        excluded_vis += v_cnt
        return kept

    iocs = _apply(raw_iocs, "ioc")
    actors = _apply(raw_actors, "threat_actor")
    malware = _apply(raw_malware, "malware")
    campaigns = _apply(raw_campaigns, "campaign")
    vulns = _apply(raw_vulns, "vulnerability")
    corrs = _apply(raw_corrs, "entity_correlation")
    reports = _apply(raw_reports, "threat_report")

    bundle = serialize_bundle(
        iocs=iocs,
        actors=actors,
        malware=malware,
        campaigns=campaigns,
        vulnerabilities=vulns,
        correlations=corrs,
        reports=reports,
    )
    exported_count = len(bundle["objects"])
    run = StixExchangeRun(
        id=uuid4(),
        organization_id=org_id,
        direction="export",
        status="ok",
        objects_total=exported_count,
        objects_exported=exported_count,
        bundle_id=str(bundle.get("id"))[:128],
        triggered_by_user_id=actor_user_id,
    )
    db.add(run)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="stix.exported",
        target_type="stix_exchange_run",
        target_id=str(run.id),
        details={
            "entity_types": sorted(types),
            "objects_exported": exported_count,
            "excluded_tlp_count": excluded_tlp,
            "excluded_visibility_count": excluded_vis,
            "include_amber": include_amber,
            "bundle_id": run.bundle_id,
        },
    )
    db.commit()
    return bundle, run, excluded_tlp, excluded_vis


def import_stix_bundle(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    bundle: dict[str, Any],
    source_name: str,
    direction: str = "import",
    connection_id: UUID | None = None,
) -> tuple[StixExchangeRun, dict[str, int], dict[str, int]]:
    try:
        bundle_id, objects = validate_stix_bundle(bundle)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    imported_by: Counter[str] = Counter()
    skipped_by: Counter[str] = Counter()

    existing_iocs = {
        (r.ioc_type, r.normalized_value)
        for r in db.execute(select(IOC).where(IOC.organization_id == org_id)).scalars().all()
    }
    existing_actors = {
        r.slug
        for r in db.execute(select(ThreatActor).where(ThreatActor.organization_id == org_id))
        .scalars()
        .all()
    }
    existing_malware = {
        r.slug
        for r in db.execute(select(MalwareFamily).where(MalwareFamily.organization_id == org_id))
        .scalars()
        .all()
    }
    existing_campaigns = {
        r.slug
        for r in db.execute(select(Campaign).where(Campaign.organization_id == org_id))
        .scalars()
        .all()
    }
    existing_vulns = {
        r.cve_id
        for r in db.execute(select(Vulnerability).where(Vulnerability.organization_id == org_id))
        .scalars()
        .all()
    }

    for obj in objects:
        stype = str(obj.get("type") or "unknown").strip().lower()
        if stype == "indicator":
            norm = normalize_stix_indicator(obj)
            if norm is None:
                skipped_by[stype] += 1
                continue
            key = (norm["ioc_type"], norm["normalized_value"])
            if key in existing_iocs:
                skipped_by[stype] += 1
                continue
            db.add(
                IOC(
                    id=uuid4(),
                    organization_id=org_id,
                    created_by_user_id=actor_user_id,
                    ioc_type=norm["ioc_type"],
                    raw_value=norm["raw_value"],
                    normalized_value=norm["normalized_value"],
                    defanged_value=norm["defanged_value"],
                    source_name=source_name[:160],
                    status="new",
                    severity="unknown",
                    confidence=int(obj.get("confidence", 50))
                    if isinstance(obj.get("confidence"), int) and 0 <= int(obj["confidence"]) <= 100
                    else 50,
                    classification="tlp_amber",
                    epistemic_label="source_claim",
                    description=str(obj.get("description") or "")[:2000] or None,
                )
            )
            existing_iocs.add(key)
            imported_by[stype] += 1
        elif stype == "threat-actor":
            name = str(obj.get("name") or "").strip()[:160]
            slug = _slugify(name)
            if not name or slug in existing_actors:
                skipped_by[stype] += 1
                continue
            db.add(
                ThreatActor(
                    id=uuid4(),
                    organization_id=org_id,
                    created_by_user_id=actor_user_id,
                    name=name,
                    slug=slug,
                    description=str(obj.get("description") or "")[:4000] or None,
                    aliases=[str(a)[:120] for a in (obj.get("aliases") or []) if str(a).strip()][
                        :20
                    ],
                )
            )
            existing_actors.add(slug)
            imported_by[stype] += 1
        elif stype == "malware":
            name = str(obj.get("name") or "").strip()[:160]
            slug = _slugify(name)
            if not name or slug in existing_malware:
                skipped_by[stype] += 1
                continue
            db.add(
                MalwareFamily(
                    id=uuid4(),
                    organization_id=org_id,
                    created_by_user_id=actor_user_id,
                    name=name,
                    slug=slug,
                    description=str(obj.get("description") or "")[:4000] or None,
                    aliases=[str(a)[:120] for a in (obj.get("aliases") or []) if str(a).strip()][
                        :20
                    ],
                )
            )
            existing_malware.add(slug)
            imported_by[stype] += 1
        elif stype == "campaign":
            name = str(obj.get("name") or "").strip()[:160]
            slug = _slugify(name)
            if not name or slug in existing_campaigns:
                skipped_by[stype] += 1
                continue
            db.add(
                Campaign(
                    id=uuid4(),
                    organization_id=org_id,
                    created_by_user_id=actor_user_id,
                    name=name,
                    slug=slug,
                    description=str(obj.get("description") or "")[:4000] or None,
                    objective=str(obj.get("objective") or "")[:1000] or None,
                )
            )
            existing_campaigns.add(slug)
            imported_by[stype] += 1
        elif stype == "vulnerability":
            cve_id = extract_cve_from_stix(obj)
            if not cve_id or cve_id in existing_vulns:
                skipped_by[stype] += 1
                continue
            db.add(
                Vulnerability(
                    id=uuid4(),
                    organization_id=org_id,
                    created_by_user_id=actor_user_id,
                    cve_id=cve_id,
                    title=str(obj.get("name") or cve_id)[:240],
                    description=str(obj.get("description") or "")[:4000] or None,
                    source_name=source_name[:160],
                )
            )
            existing_vulns.add(cve_id)
            imported_by[stype] += 1
        else:
            skipped_by[stype] += 1

    total = len(objects)
    imported = sum(imported_by.values())
    skipped = sum(skipped_by.values())
    run_status = "ok" if skipped == 0 else ("partial" if imported > 0 else "ok")
    run = StixExchangeRun(
        id=uuid4(),
        organization_id=org_id,
        direction=direction,
        connection_id=connection_id,
        status=run_status,
        objects_total=total,
        objects_imported=imported,
        objects_skipped=skipped,
        bundle_id=bundle_id,
        triggered_by_user_id=actor_user_id,
    )
    db.add(run)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="stix.imported",
        target_type="stix_exchange_run",
        target_id=str(run.id),
        details={
            "direction": direction,
            "objects_total": total,
            "objects_imported": imported,
            "objects_skipped": skipped,
            "bundle_id": bundle_id,
        },
    )
    db.commit()
    return run, dict(imported_by), dict(skipped_by)


def create_taxii_connection(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: TaxiiConnectionCreateRequest,
) -> TaxiiConnection:
    try:
        safe_url = validate_taxii_url(payload.api_root_url, resolve_dns=False)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None

    dup = db.execute(
        select(TaxiiConnection)
        .where(TaxiiConnection.organization_id == org_id)
        .where(TaxiiConnection.name == payload.name)
    ).scalar_one_or_none()
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A TAXII connection with this name already exists.",
        )

    conn = TaxiiConnection(
        id=uuid4(),
        organization_id=org_id,
        name=payload.name,
        api_root_url=safe_url,
        collection_id=payload.collection_id,
        auth_mode=payload.auth_mode,
        secret_env_var_name=payload.secret_env_var_name,
        is_enabled=payload.is_enabled,
        poll_interval_minutes=payload.poll_interval_minutes,
        last_status="never" if payload.is_enabled else "disabled",
        created_by_user_id=actor_user_id,
    )
    db.add(conn)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="taxii.connection_created",
        target_type="taxii_connection",
        target_id=str(conn.id),
        details={"name": conn.name, "auth_mode": conn.auth_mode, "is_enabled": conn.is_enabled},
    )
    db.commit()
    return conn


def update_taxii_connection(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    connection_id: UUID,
    payload: TaxiiConnectionUpdateRequest,
) -> TaxiiConnection:
    conn = db.execute(
        select(TaxiiConnection)
        .where(TaxiiConnection.id == connection_id)
        .where(TaxiiConnection.organization_id == org_id)
    ).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=404, detail="TAXII connection not found.")

    if payload.api_root_url is not None:
        try:
            conn.api_root_url = validate_taxii_url(payload.api_root_url, resolve_dns=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
    if payload.name is not None:
        conn.name = payload.name.strip()
    if payload.collection_id is not None:
        conn.collection_id = payload.collection_id.strip()
    if payload.auth_mode is not None:
        conn.auth_mode = payload.auth_mode
    if payload.secret_env_var_name is not None:
        conn.secret_env_var_name = payload.secret_env_var_name
    if payload.poll_interval_minutes is not None:
        conn.poll_interval_minutes = payload.poll_interval_minutes
    if payload.is_enabled is not None:
        conn.is_enabled = payload.is_enabled
        if not payload.is_enabled:
            conn.last_status = "disabled"
        elif conn.last_status == "disabled":
            conn.last_status = "never"

    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="taxii.connection_updated",
        target_type="taxii_connection",
        target_id=str(conn.id),
        details={"is_enabled": conn.is_enabled, "auth_mode": conn.auth_mode},
    )
    db.commit()
    return conn


def poll_connection_and_import(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    connection_id: UUID,
    transport: httpx.BaseTransport | None = None,
) -> tuple[StixExchangeRun, dict[str, int], dict[str, int]]:
    conn = db.execute(
        select(TaxiiConnection)
        .where(TaxiiConnection.id == connection_id)
        .where(TaxiiConnection.organization_id == org_id)
    ).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=404, detail="TAXII connection not found.")
    if not conn.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="TAXII connection is disabled. Enable it before polling.",
        )

    now = datetime.now(UTC)
    try:
        bundle = poll_taxii_collection(
            api_root_url=conn.api_root_url,
            collection_id=conn.collection_id,
            auth_mode=conn.auth_mode,
            secret_env_var_name=conn.secret_env_var_name,
            added_after=conn.last_added_after,
            transport=transport,
        )
    except TaxiiClientError as exc:
        err = str(exc)[:240]
        conn.last_status = "error"
        conn.last_polled_at = now
        conn.last_error_summary = err
        err_run = StixExchangeRun(
            id=uuid4(),
            organization_id=org_id,
            direction="taxii_poll",
            connection_id=conn.id,
            status="error",
            error_summary=err,
            triggered_by_user_id=actor_user_id,
        )
        db.add(err_run)
        db.commit()
        raise HTTPException(status_code=502, detail=err) from None

    conn.last_status = "ok"
    conn.last_polled_at = now
    conn.last_added_after = now
    conn.last_error_summary = None
    return import_stix_bundle(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        bundle=bundle,
        source_name=f"TAXII: {conn.name}",
        direction="taxii_poll",
        connection_id=conn.id,
    )
