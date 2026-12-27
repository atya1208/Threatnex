from __future__ import annotations

import csv
import io
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    AIAssistantRun,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    IntelligenceSource,
    MitreMapping,
    ThreatReport,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.iocs.validator import neutralize_csv_cell
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/analytics", tags=["Advanced Analytics"])
logger = logging.getLogger("threatnex.analytics")

_ALLOWED_WINDOWS = (7, 30, 90)


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _safe_scalars(
    db: Session,
    stmt: Any,
    *,
    org_id: UUID,
    actor_user_id: UUID | None = None,
    actor_role: str | None = None,
    label: str = "query",
) -> list[Any]:
    """Execute an analytics query defensively so one failing table never 500s the overview."""
    try:
        return list(db.execute(stmt).scalars().all())
    except SQLAlchemyError as exc:
        logger.warning("analytics_query_skipped", extra={"label": label, "exc": type(exc).__name__})
        if hasattr(db, "rollback"):
            try:
                db.rollback()
            except Exception:
                pass
        if actor_user_id is not None and actor_role is not None:
            try:
                set_tenant_context(
                    db, org_id, actor_user_id=actor_user_id, actor_role=actor_role
                )
            except Exception:
                pass
        return []


def build_analytics_overview(
    db: Session,
    *,
    org_id: UUID,
    window_days: int = 30,
    now: datetime | None = None,
    actor_user_id: UUID | None = None,
    actor_role: str | None = None,
) -> dict[str, Any]:
    ref_now = now or datetime.now(UTC)
    cutoff = ref_now - timedelta(days=window_days)

    intel_rows = _safe_scalars(
        db,
        select(IntelligenceItem).where(
            or_(
                IntelligenceItem.organization_id.is_(None),
                IntelligenceItem.organization_id == org_id,
            )
        ),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="intelligence_items",
    )
    ioc_rows = _safe_scalars(
        db,
        select(IOC).where(IOC.organization_id == org_id),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="iocs",
    )
    adv_rows = _safe_scalars(
        db,
        select(CertInAdvisory).where(
            or_(
                CertInAdvisory.organization_id.is_(None),
                CertInAdvisory.organization_id == org_id,
            )
        ),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="certin_advisories",
    )
    source_rows = _safe_scalars(
        db,
        select(IntelligenceSource).where(
            or_(
                IntelligenceSource.organization_id.is_(None),
                IntelligenceSource.organization_id == org_id,
            )
        ),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="intelligence_sources",
    )
    mitre_rows = _safe_scalars(
        db,
        select(MitreMapping).where(
            or_(
                MitreMapping.organization_id.is_(None),
                MitreMapping.organization_id == org_id,
            )
        ),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="mitre_mappings",
    )
    report_rows = _safe_scalars(
        db,
        select(ThreatReport).where(ThreatReport.organization_id == org_id),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="threat_reports",
    )
    hunt_rows = _safe_scalars(
        db,
        select(HuntCase).where(HuntCase.organization_id == org_id),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="hunt_cases",
    )
    ai_rows = _safe_scalars(
        db,
        select(AIAssistantRun).where(AIAssistantRun.organization_id == org_id),
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        label="ai_assistant_runs",
    )

    # Real daily buckets over window_days (zero fake numbers)
    daily_intel: Counter[str] = Counter()
    daily_iocs: Counter[str] = Counter()
    daily_adv: Counter[str] = Counter()

    def _in_window(dt: datetime | None) -> str | None:
        if not isinstance(dt, datetime):
            return None
        aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        if aware < cutoff:
            return None
        return aware.astimezone(UTC).strftime("%Y-%m-%d")

    for r in intel_rows:
        day = _in_window(getattr(r, "collected_at", None) or getattr(r, "created_at", None))
        if day:
            daily_intel[day] += 1
    for r in ioc_rows:
        day = _in_window(getattr(r, "created_at", None))
        if day:
            daily_iocs[day] += 1
    for r in adv_rows:
        day = _in_window(getattr(r, "collected_at", None) or getattr(r, "created_at", None))
        if day:
            daily_adv[day] += 1

    all_days = sorted(set(daily_intel) | set(daily_iocs) | set(daily_adv))
    daily_intake_trend = [
        {
            "date": d,
            "intel_items": daily_intel[d],
            "iocs": daily_iocs[d],
            "advisories": daily_adv[d],
        }
        for d in all_days
    ]

    ioc_by_type_and_severity: dict[str, dict[str, int]] = {}
    for r in ioc_rows:
        ioc_type = str(getattr(r, "ioc_type", None) or "unknown").strip() or "unknown"
        severity = str(getattr(r, "severity", None) or "unknown").strip() or "unknown"
        t_bucket = ioc_by_type_and_severity.setdefault(ioc_type, {})
        t_bucket[severity] = t_bucket.get(severity, 0) + 1

    rel_counter: Counter[str] = Counter()
    for r in source_rows:
        raw_tier = str(getattr(r, "reliability_tier", None) or "F_cannot_be_judged").strip()
        tier_key = raw_tier[0].upper() if raw_tier else "F"
        if tier_key not in ("A", "B", "C", "D", "E", "F"):
            tier_key = "F"
        rel_counter[tier_key] += 1

    mitre_counter = Counter(
        str(getattr(r, "technique_id", None) or "UNKNOWN").strip() or "UNKNOWN"
        for r in mitre_rows
    )
    top_mitre_techniques = [
        {"technique_id": tid, "count": cnt} for tid, cnt in mitre_counter.most_common(10)
    ]

    return {
        "window_days": window_days,
        "generated_at_utc": ref_now.isoformat().replace("+00:00", "Z"),
        "daily_intake_trend": daily_intake_trend,
        "ioc_by_type_and_severity": ioc_by_type_and_severity,
        "source_reliability_distribution": {
            tier: rel_counter.get(tier, 0) for tier in ("A", "B", "C", "D", "E", "F")
        },
        "top_mitre_techniques": top_mitre_techniques,
        "report_workflow_breakdown": dict(
            Counter(str(getattr(r, "workflow_status", None) or "unknown") for r in report_rows)
        ),
        "hunt_case_status_breakdown": dict(
            Counter(str(getattr(r, "status", None) or "unknown") for r in hunt_rows)
        ),
        "ai_review_breakdown": dict(
            Counter(str(getattr(r, "review_status", None) or "unknown") for r in ai_rows)
        ),
    }


@router.get("")
@router.get("/overview")
def get_analytics_overview(
    window_days: int = Query(default=30),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    safe_window = window_days if window_days in _ALLOWED_WINDOWS else 30
    return build_analytics_overview(
        db,
        org_id=user.organization_id,
        window_days=safe_window,
        actor_user_id=user.id,
        actor_role=user.role,
    )


@router.get("/export.csv")
def export_analytics_csv(
    window_days: int = Query(default=30),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    safe_window = window_days if window_days in _ALLOWED_WINDOWS else 30
    data = build_analytics_overview(db, org_id=user.organization_id, window_days=safe_window)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "key", "metric", "value"])
    for pt in data["daily_intake_trend"]:
        writer.writerow(
            ["daily_intake", neutralize_csv_cell(pt["date"]), "intel_items", pt["intel_items"]]
        )
        writer.writerow(["daily_intake", neutralize_csv_cell(pt["date"]), "iocs", pt["iocs"]])
        writer.writerow(
            ["daily_intake", neutralize_csv_cell(pt["date"]), "advisories", pt["advisories"]]
        )
    for tier, count in data["source_reliability_distribution"].items():
        writer.writerow(["source_reliability", neutralize_csv_cell(tier), "count", count])
    for item in data["top_mitre_techniques"]:
        writer.writerow(
            ["top_mitre", neutralize_csv_cell(item["technique_id"]), "count", item["count"]]
        )
    for k, v in data["report_workflow_breakdown"].items():
        writer.writerow(["report_workflow", neutralize_csv_cell(k), "count", v])
    for k, v in data["hunt_case_status_breakdown"].items():
        writer.writerow(["hunt_status", neutralize_csv_cell(k), "count", v])
    for k, v in data["ai_review_breakdown"].items():
        writer.writerow(["ai_review", neutralize_csv_cell(k), "count", v])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="threatnex-analytics-{safe_window}d.csv"'
        },
    )


@router.get("/export.txt")
def export_analytics_txt(
    window_days: int = Query(default=30),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    safe_window = window_days if window_days in _ALLOWED_WINDOWS else 30
    data = build_analytics_overview(db, org_id=user.organization_id, window_days=safe_window)

    lines = [
        f"THREATNEX Analytics Summary ({safe_window} days)",
        f"Generated (UTC): {data['generated_at_utc']}",
        "",
        "== Daily Intake Trend ==",
    ]
    if data["daily_intake_trend"]:
        for pt in data["daily_intake_trend"]:
            lines.append(
                f"  {pt['date']}: intel={pt['intel_items']}, "
                f"iocs={pt['iocs']}, advisories={pt['advisories']}"
            )
    else:
        lines.append("  No intake records in this window.")

    lines.extend(["", "== Source Reliability (Admiralty A-F) =="])
    for tier, count in data["source_reliability_distribution"].items():
        lines.append(f"  {tier}: {count}")

    lines.extend(["", "== Top MITRE ATT&CK Techniques =="])
    if data["top_mitre_techniques"]:
        for item in data["top_mitre_techniques"]:
            lines.append(f"  {item['technique_id']}: {item['count']}")
    else:
        lines.append("  None mapped yet.")

    lines.extend(["", "== Report Workflow Breakdown =="])
    for k, v in data["report_workflow_breakdown"].items():
        lines.append(f"  {k}: {v}")

    lines.extend(["", "== Hunt Case Status Breakdown =="])
    for k, v in data["hunt_case_status_breakdown"].items():
        lines.append(f"  {k}: {v}")

    lines.extend(["", "== AI Review Breakdown =="])
    for k, v in data["ai_review_breakdown"].items():
        lines.append(f"  {k}: {v}")

    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="threatnex-analytics-{safe_window}d.txt"',
            "X-Content-Type-Options": "nosniff",
        },
    )
