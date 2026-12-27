from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/ai", tags=["AI Intel Search"])
logger = logging.getLogger("threatnex.ai.query_intel")

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "for",
        "from",
        "in",
        "last",
        "latest",
        "me",
        "news",
        "of",
        "on",
        "recent",
        "show",
        "the",
        "this",
        "today",
        "todays",
        "today's",
        "with",
    }
)


class QueryIntelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=500)
    limit: int = Field(default=12, ge=1, le=50)


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _safe_scalars(db: Session, stmt: Any, user: User, *, label: str) -> list[Any]:
    """Execute a query safely so one failing table never causes HTTP 500."""
    try:
        return list(db.execute(stmt).scalars().all())
    except SQLAlchemyError as exc:
        logger.warning("query_intel_skipped", extra={"label": label, "exc": type(exc).__name__})
        if hasattr(db, "rollback"):
            try:
                db.rollback()
            except Exception:
                pass
        try:
            _bind_context(db, user)
        except Exception:
            pass
        return []


def parse_query_hints(query: str, *, now: datetime | None = None) -> dict[str, Any]:
    ref_now = now or datetime.now(UTC)
    lower = query.lower()

    date_from: datetime | None = None
    date_label: str | None = None
    if "today" in lower:
        date_from = ref_now.replace(hour=0, minute=0, second=0, microsecond=0)
        date_label = "today"
    elif "7 day" in lower or "week" in lower:
        date_from = ref_now - timedelta(days=7)
        date_label = "last 7 days"
    elif "30 day" in lower or "month" in lower:
        date_from = ref_now - timedelta(days=30)
        date_label = "last 30 days"

    region: str | None = None
    if "india" in lower or "indian" in lower:
        region = "india"
    elif "south asia" in lower:
        region = "south_asia"

    source_hint: str | None = "certin" if ("cert-in" in lower or "certin" in lower) else None
    severity_hint: str | None = None
    if "critical" in lower:
        severity_hint = "critical"
    elif "high" in lower:
        severity_hint = "high"

    cves = [m.upper() for m in _CVE_RE.findall(query)]
    ips = _IP_RE.findall(query)
    hashes = [m.lower() for m in _HASH_RE.findall(query)]

    raw_tokens = re.findall(r"[a-zA-Z0-9._-]+", lower)
    keywords = [t for t in raw_tokens if len(t) >= 2 and t not in _STOP_WORDS][:8]

    return {
        "date_from": date_from,
        "date_label": date_label,
        "region": region,
        "source_hint": source_hint,
        "severity_hint": severity_hint,
        "cves": cves,
        "ips": ips,
        "hashes": hashes,
        "keywords": keywords,
    }


def _iso(dt: Any) -> str | None:
    if isinstance(dt, datetime):
        aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return None


def _matches_hints(text: str, hints: dict[str, Any]) -> bool:
    hay = text.lower()
    if hints["cves"] and any(c.lower() in hay for c in hints["cves"]):
        return True
    if hints["ips"] and any(ip in hay for ip in hints["ips"]):
        return True
    if hints["hashes"] and any(h in hay for h in hints["hashes"]):
        return True
    if hints["region"] and hints["region"].replace("_", " ") in hay:
        return True
    keywords = hints["keywords"]
    if not keywords:
        return True
    return any(kw in hay for kw in keywords)


@router.post("/query-intel")
def query_intel(
    payload: QueryIntelRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    """Offline, zero-cost natural-language intelligence search across core CTI tables."""
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    _bind_context(db, user)

    hints = parse_query_hints(payload.query)
    date_from: datetime | None = hints["date_from"]
    per_table = max(5, min(25, payload.limit))
    results: list[dict[str, Any]] = []

    def _in_date(dt: Any) -> bool:
        if date_from is None:
            return True
        if not isinstance(dt, datetime):
            return False
        aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        return aware >= date_from

    # 1. Intelligence Items (skip only if user explicitly asked exclusively for CERT-In)
    if hints["source_hint"] != "certin" or "news" in payload.query.lower():
        intel_rows = _safe_scalars(
            db,
            select(IntelligenceItem)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == org_id,
                )
            )
            .order_by(IntelligenceItem.collected_at.desc())
            .limit(50),
            user,
            label="intelligence_items",
        )
        added = 0
        for item in intel_rows:
            ts = getattr(item, "collected_at", None) or getattr(item, "created_at", None)
            if not _in_date(ts):
                continue
            title = str(getattr(item, "title", "") or "Untitled Intelligence Item")
            summary = str(getattr(item, "summary", "") or getattr(item, "clean_text", "") or "")
            sev = str(getattr(item, "severity_hint", "") or "info").lower()
            region = str(getattr(item, "region", "") or "global").lower()
            if hints["severity_hint"] and sev != hints["severity_hint"]:
                continue
            if not _matches_hints(f"{title} {summary} {region}", hints):
                continue
            results.append(
                {
                    "entity_type": "intel",
                    "id": str(item.id),
                    "title": title,
                    "summary": summary[:220],
                    "severity": sev,
                    "region": region,
                    "route": "#/feeds",
                    "timestamp": _iso(ts),
                }
            )
            added += 1
            if added >= per_table:
                break

    # 2. CERT-In Advisories
    adv_rows = _safe_scalars(
        db,
        select(CertInAdvisory)
        .where(
            or_(
                CertInAdvisory.organization_id.is_(None),
                CertInAdvisory.organization_id == org_id,
            )
        )
        .order_by(CertInAdvisory.collected_at.desc())
        .limit(50),
        user,
        label="certin_advisories",
    )
    added = 0
    for adv in adv_rows:
        ts = getattr(adv, "collected_at", None) or getattr(adv, "created_at", None)
        if not _in_date(ts):
            continue
        title = str(getattr(adv, "title", "") or "CERT-In Advisory")
        summary = str(getattr(adv, "summary", "") or "")
        sev = str(
            getattr(adv, "severity", "") or getattr(adv, "severity_hint", "") or "medium"
        ).lower()
        if hints["severity_hint"] and sev != hints["severity_hint"]:
            continue
        if hints["source_hint"] != "certin" and not _matches_hints(
            f"{title} {summary} cert-in india", hints
        ):
            continue
        results.append(
            {
                "entity_type": "advisory",
                "id": str(adv.id),
                "title": title,
                "summary": summary[:220],
                "severity": sev,
                "region": "india",
                "route": "#/certin",
                "timestamp": _iso(ts),
            }
        )
        added += 1
        if added >= per_table:
            break

    # 3. IOCs
    ioc_rows = _safe_scalars(
        db,
        select(IOC).where(IOC.organization_id == org_id).order_by(IOC.created_at.desc()).limit(50),
        user,
        label="iocs",
    )
    added = 0
    for ioc in ioc_rows:
        ts = getattr(ioc, "created_at", None)
        if not _in_date(ts):
            continue
        defanged = str(
            getattr(ioc, "defanged_value", "") or getattr(ioc, "normalized_value", "") or ""
        )
        sev = str(getattr(ioc, "severity", "") or "medium").lower()
        desc = str(getattr(ioc, "description", "") or "")
        if hints["severity_hint"] and sev != hints["severity_hint"]:
            continue
        if not _matches_hints(
            f"{defanged} {getattr(ioc, 'normalized_value', '')} {desc} {ioc.ioc_type}", hints
        ):
            continue
        results.append(
            {
                "entity_type": "ioc",
                "id": str(ioc.id),
                "title": defanged or "Indicator",
                "summary": f"{str(ioc.ioc_type).upper()} indicator"
                + (f" — {desc[:160]}" if desc else ""),
                "severity": sev,
                "region": "global",
                "route": "#/iocs",
                "timestamp": _iso(ts),
            }
        )
        added += 1
        if added >= per_table:
            break

    # 4. Campaigns
    camp_rows = _safe_scalars(
        db,
        select(Campaign)
        .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
        .order_by(Campaign.created_at.desc())
        .limit(30),
        user,
        label="campaigns",
    )
    added = 0
    for camp in camp_rows:
        ts = getattr(camp, "created_at", None)
        if not _in_date(ts):
            continue
        name = str(getattr(camp, "name", "") or "Unnamed Campaign")
        desc = str(getattr(camp, "description", "") or "")
        if not _matches_hints(f"{name} {desc} campaign", hints):
            continue
        results.append(
            {
                "entity_type": "campaign",
                "id": str(camp.id),
                "title": name,
                "summary": desc[:220] or "Active tracked threat campaign.",
                "severity": str(getattr(camp, "severity", None) or "high").lower(),
                "region": "global",
                "route": "#/campaigns",
                "timestamp": _iso(ts),
            }
        )
        added += 1
        if added >= per_table:
            break

    # 5. Hunt Cases
    hunt_rows = _safe_scalars(
        db,
        select(HuntCase)
        .where(HuntCase.organization_id == org_id)
        .order_by(HuntCase.created_at.desc())
        .limit(20),
        user,
        label="hunt_cases",
    )
    added = 0
    for hc in hunt_rows:
        ts = getattr(hc, "created_at", None)
        if not _in_date(ts):
            continue
        title = str(getattr(hc, "title", "") or "Hunt Case")
        hyp = str(getattr(hc, "hypothesis", "") or "")
        if not _matches_hints(f"{title} {hyp} hunt", hints):
            continue
        results.append(
            {
                "entity_type": "hunt_case",
                "id": str(hc.id),
                "title": title,
                "summary": hyp[:220] or "Active threat hunting investigation.",
                "severity": str(getattr(hc, "priority", None) or "medium").lower(),
                "region": "global",
                "route": "#/hunting-room",
                "timestamp": _iso(ts),
            }
        )
        added += 1
        if added >= per_table:
            break

    trimmed = results[: payload.limit]
    summary_msg = (
        f"Found {len(trimmed)} matching intelligence record(s)."
        if trimmed
        else (
            "No matching records found. Try broader keywords, CVE IDs, "
            "or click Fetch Enabled in Feed Engine."
        )
    )
    return {
        "query": payload.query,
        "mode": "offline_deterministic_intel_search",
        "summary": summary_msg,
        "parsed_hints": {
            "date_label": hints["date_label"],
            "region": hints["region"],
            "source_hint": hints["source_hint"],
            "severity_hint": hints["severity_hint"],
            "cves": hints["cves"],
            "ips": hints["ips"],
            "hashes": hints["hashes"],
            "keywords": hints["keywords"],
        },
        "total": len(trimmed),
        "results": trimmed,
    }
