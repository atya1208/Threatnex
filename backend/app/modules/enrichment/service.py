from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    EnrichmentProviderConfig,
    IOCEnrichmentRecord,
    IOCEnrichmentRun,
)
from app.modules.enrichment.providers import (
    ALL_PROVIDERS,
    DEFAULT_TTL_HOURS,
    default_providers_for_ioc,
    run_provider_for_ioc,
)
from app.modules.enrichment.registry import (
    check_daily_quota_available,
    record_provider_usage_and_health,
)
from app.modules.security.ssrf import ResolverFn, default_dns_resolver
from app.modules.users.audit import record_audit_event

FAILED_STATUSES: frozenset[str] = frozenset(
    {"timeout", "rate_limited", "quota_exhausted", "provider_error", "error", "ssrf_blocked"}
)
CONFIDENTIAL_CLASSIFICATIONS: frozenset[str] = frozenset({"tlp_amber_strict", "tlp_red"})
DATA_INTEGRITY_NOTICE = (
    "Unavailable or missing enrichment data is unknown and must never be treated "
    "as proof that an indicator is benign."
)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def is_record_stale(record: IOCEnrichmentRecord, *, now: datetime | None = None) -> bool:
    if record.status != "ok":
        return True
    ref = now or datetime.now(UTC)
    exp = _as_utc(record.expires_at)
    if exp is None:
        return True
    return exp <= ref


def _compute_run_status(
    succeeded: int,
    no_data: int,
    unsupported: int,
    failed: int,
) -> str:
    total = succeeded + no_data + unsupported + failed
    if total == 0:
        return "unavailable"
    if succeeded == total:
        return "ok"
    if succeeded > 0:
        return "partial"
    if failed > 0:
        return "error"
    return "unavailable"


def _select_providers(ioc_type: str, requested: list[str] | None) -> list[str]:
    if requested:
        deduped: list[str] = []
        for p in requested:
            if p not in deduped:
                deduped.append(p)
        return deduped
    defaults = default_providers_for_ioc(ioc_type)
    # Hash IOCs still emit a single explicit unsupported record so analysts see the honest gap.
    return defaults if defaults else [ALL_PROVIDERS[0]]


def enrich_org_ioc(
    db: Session,
    *,
    ioc: IOC,
    actor_org_id: UUID,
    actor_user_id: UUID | None,
    providers: list[str] | None = None,
    force_refresh: bool = False,
    confirm_public_lookup: bool = False,
    enforce_privacy_gate: bool = False,
    provider_configs: dict[str, EnrichmentProviderConfig] | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver: ResolverFn = default_dns_resolver,
) -> tuple[IOCEnrichmentRun, list[tuple[IOCEnrichmentRecord, bool]]]:
    """Run passive zero-key enrichment for an org-private IOC and persist records + run."""
    started_at = datetime.now(UTC)
    start_mono = time.monotonic()
    selected = _select_providers(ioc.ioc_type, providers)
    cfg_map = provider_configs or {}

    if enforce_privacy_gate and ioc.classification in CONFIDENTIAL_CLASSIFICATIONS:
        gated = [
            pid
            for pid in selected
            if (
                (
                    pid in cfg_map
                    and cfg_map[pid].privacy_classification == "public_lookup"
                    and cfg_map[pid].requires_analyst_confirmation_for_confidential
                )
                or pid not in cfg_map
            )
        ]
        if gated and not confirm_public_lookup:
            record_audit_event(
                db,
                organization_id=actor_org_id,
                actor_user_id=actor_user_id,
                action="enrichment.privacy_gate_blocked",
                target_type="ioc",
                target_id=str(ioc.id),
                details={
                    "classification": ioc.classification,
                    "providers": gated,
                },
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "PRIVACY_CONFIRMATION_REQUIRED",
                    "message": (
                        f"IOC is marked {ioc.classification.upper()}. Confirm before sending "
                        "it to external public lookup providers."
                    ),
                    "classification": ioc.classification,
                    "providers": gated,
                },
            )
        if gated and confirm_public_lookup:
            record_audit_event(
                db,
                organization_id=actor_org_id,
                actor_user_id=actor_user_id,
                action="enrichment.public_lookup_confirmed",
                target_type="ioc",
                target_id=str(ioc.id),
                details={"classification": ioc.classification, "providers": gated},
            )

    existing_rows = list(
        db.execute(
            select(IOCEnrichmentRecord)
            .where(IOCEnrichmentRecord.organization_id == actor_org_id)
            .where(IOCEnrichmentRecord.ioc_id == ioc.id)
            .order_by(IOCEnrichmentRecord.queried_at.desc(), IOCEnrichmentRecord.id.desc())
        )
        .scalars()
        .all()
    )
    latest_ok_by_provider: dict[str, IOCEnrichmentRecord] = {}
    for row in existing_rows:
        if row.provider not in latest_ok_by_provider and row.status == "ok":
            latest_ok_by_provider[row.provider] = row

    succeeded = 0
    no_data = 0
    unsupported = 0
    failed = 0
    output: list[tuple[IOCEnrichmentRecord, bool]] = []

    for provider_id in selected:
        cfg = cfg_map.get(provider_id)
        cached = latest_ok_by_provider.get(provider_id)
        if not force_refresh and cached is not None and not is_record_stale(cached, now=started_at):
            succeeded += 1
            output.append((cached, True))
            continue

        if cfg is not None and not cfg.is_enabled:
            rec = IOCEnrichmentRecord(
                organization_id=actor_org_id,
                ioc_id=ioc.id,
                triggered_by_user_id=actor_user_id,
                provider=provider_id,
                lookup_target=ioc.normalized_value,
                status="unsupported",
                summary=f"Provider '{provider_id}' is disabled by organization admin.",
                normalized_data={},
                limitations="Enable provider in Provider Catalog to run lookup.",
                epistemic_label="source_claim",
                http_status=None,
                duration_ms=0,
                queried_at=datetime.now(UTC),
                expires_at=None,
            )
            db.add(rec)
            output.append((rec, False))
            unsupported += 1
            continue

        if not check_daily_quota_available(cfg, now=started_at):
            rec = IOCEnrichmentRecord(
                organization_id=actor_org_id,
                ioc_id=ioc.id,
                triggered_by_user_id=actor_user_id,
                provider=provider_id,
                lookup_target=ioc.normalized_value,
                status="quota_exhausted",
                summary=f"Daily quota exhausted for provider '{provider_id}'.",
                normalized_data={},
                limitations="Quota resets at 00:00 UTC or increase limit in Provider Catalog.",
                epistemic_label="source_claim",
                http_status=429,
                duration_ms=0,
                queried_at=datetime.now(UTC),
                expires_at=None,
            )
            db.add(rec)
            output.append((rec, False))
            failed += 1
            continue

        result = run_provider_for_ioc(
            provider_id,
            ioc_type=ioc.ioc_type,
            normalized_value=ioc.normalized_value,
            transport=transport,
            resolver=resolver,
        )
        record_provider_usage_and_health(
            cfg,
            result_status=result.status,
            error_summary=result.summary if result.status in FAILED_STATUSES else None,
            now=started_at,
        )
        queried_at = datetime.now(UTC)
        expires_at = (
            queried_at + timedelta(hours=DEFAULT_TTL_HOURS) if result.status == "ok" else None
        )
        rec = IOCEnrichmentRecord(
            organization_id=actor_org_id,
            ioc_id=ioc.id,
            triggered_by_user_id=actor_user_id,
            provider=result.provider,
            lookup_target=result.lookup_target,
            status=result.status,
            summary=result.summary,
            normalized_data=dict(result.normalized_data),
            limitations=result.limitations,
            epistemic_label=result.epistemic_label,
            http_status=result.http_status,
            duration_ms=result.duration_ms,
            queried_at=queried_at,
            expires_at=expires_at,
        )
        db.add(rec)
        output.append((rec, False))

        if result.status == "ok":
            succeeded += 1
        elif result.status == "no_data":
            no_data += 1
        elif result.status == "unsupported":
            unsupported += 1
        else:
            failed += 1

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - start_mono) * 1000))
    run_status = _compute_run_status(succeeded, no_data, unsupported, failed)

    run = IOCEnrichmentRun(
        organization_id=actor_org_id,
        ioc_id=ioc.id,
        triggered_by_user_id=actor_user_id,
        providers_requested=list(selected),
        status=run_status,
        succeeded_count=succeeded,
        no_data_count=no_data,
        unsupported_count=unsupported,
        failed_count=failed,
        duration_ms=duration_ms,
        started_at=started_at,
        finished_at=finished_at,
    )
    db.add(run)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="enrichment.ioc_completed",
        target_type="ioc",
        target_id=str(ioc.id),
        details={
            "ioc_type": ioc.ioc_type,
            "providers_requested": list(selected),
            "run_status": run_status,
            "succeeded_count": succeeded,
            "no_data_count": no_data,
            "unsupported_count": unsupported,
            "failed_count": failed,
            "force_refresh": force_refresh,
        },
    )
    db.commit()
    return run, output
