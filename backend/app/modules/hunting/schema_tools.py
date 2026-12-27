from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    HuntCase,
    IntelligenceItem,
    IntelligenceSource,
    MalwareFamily,
    ThreatActor,
    User,
    UserSession,
    Vulnerability,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/hunting", tags=["Threat Hunting Room Schema & Summaries"])

SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "schemas" / "threat-hunting-room-module.schema.json"
)

RELATIONSHIP_EDGES_21: tuple[str, ...] = (
    "resolves_to",
    "hosts",
    "communicates_with",
    "drops",
    "downloads_from",
    "impersonates",
    "linked_to_cve",
    "exploits",
    "shares_certificate_with",
    "shares_asn_with",
    "shares_nameserver_with",
    "redirects_to",
    "beacon_to",
    "attributed_to",
    "uses_malware",
    "uses_technique",
    "targets_sector",
    "targets_region",
    "seen_in_campaign",
    "references_source",
    "analyst_hypothesis",
)

INTERNAL_SEARCH_SOURCES: tuple[str, ...] = (
    "siem",
    "edr",
    "dns_logs",
    "proxy_logs",
    "firewall_logs",
    "email_gateway",
    "cloud_logs",
    "identity_logs",
)

_REQUIRED_TOP_KEYS = ("case_code", "title", "status", "classification", "nodes", "edges")
_VALID_STATUSES = frozenset({"open", "active", "closed", "archived"})
_VALID_TLPS = frozenset({"tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red"})


def load_hunting_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def validate_hunt_case_payload(payload: dict[str, Any]) -> list[str]:
    """Validate a Hunt Case JSON export against the canonical Hunting Room schema rules."""
    errors: list[str] = []
    for key in _REQUIRED_TOP_KEYS:
        if key not in payload:
            errors.append(f"Missing required field '{key}'.")
    if "status" in payload and payload["status"] not in _VALID_STATUSES:
        errors.append(f"Invalid status '{payload['status']}'.")
    if "classification" in payload and payload["classification"] not in _VALID_TLPS:
        errors.append(f"Invalid classification '{payload['classification']}'.")
    if "nodes" in payload and not isinstance(payload["nodes"], list):
        errors.append("'nodes' must be an array.")
    if "edges" in payload and not isinstance(payload["edges"], list):
        errors.append("'edges' must be an array.")
    return errors


@router.get("/schema-meta")
def get_hunting_schema_meta(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    return {
        "schema": load_hunting_schema(),
        "relationship_edges": list(RELATIONSHIP_EDGES_21),
        "internal_search_sources": list(INTERNAL_SEARCH_SOURCES),
        "suggested_query_templates": [
            {"source": src, "template": f"{src}: indicator OR cve_id | stats count by host"}
            for src in INTERNAL_SEARCH_SOURCES
        ],
    }


@router.post("/validate-export")
def validate_hunting_export(
    payload: dict[str, Any],
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    errors = validate_hunt_case_payload(payload)
    if errors:
        raise HTTPException(status_code=422, detail={"valid": False, "errors": errors})
    return {"valid": True, "errors": []}


@router.get("/summaries")
def get_hunt_summaries(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    """Return real daily & weekly Hunt Summaries from persisted DB tables."""
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id, actor_role=user.role)

    now = datetime.now(UTC)
    day_cutoff = now - timedelta(days=1)
    week_cutoff = now - timedelta(days=7)

    def _within(dt: Any, cutoff: datetime) -> bool:
        if not isinstance(dt, datetime):
            return False
        aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        return aware >= cutoff

    sources = list(
        db.execute(
            select(IntelligenceSource).where(
                or_(
                    IntelligenceSource.organization_id.is_(None),
                    IntelligenceSource.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    items = list(
        db.execute(
            select(IntelligenceItem).where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    iocs = list(db.execute(select(IOC).where(IOC.organization_id == org_id)).scalars().all())
    cases = list(
        db.execute(select(HuntCase).where(HuntCase.organization_id == org_id)).scalars().all()
    )
    vulns = list(
        db.execute(
            select(Vulnerability).where(
                or_(
                    Vulnerability.organization_id.is_(None),
                    Vulnerability.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    malware = list(
        db.execute(
            select(MalwareFamily).where(
                or_(
                    MalwareFamily.organization_id.is_(None),
                    MalwareFamily.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    actors = list(
        db.execute(
            select(ThreatActor).where(
                or_(
                    ThreatActor.organization_id.is_(None),
                    ThreatActor.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )

    def _bucket(cutoff: datetime) -> dict[str, int]:
        return {
            "sources_checked": sum(
                1 for s in sources if _within(getattr(s, "last_fetched_at", None), cutoff)
            ),
            "references_collected": sum(
                1 for it in items if _within(getattr(it, "collected_at", None), cutoff)
            ),
            "observables_added": sum(
                1 for i in iocs if _within(getattr(i, "created_at", None), cutoff)
            ),
            "cases_opened": sum(
                1 for c in cases if _within(getattr(c, "created_at", None), cutoff)
            ),
            "cases_closed": sum(1 for c in cases if _within(getattr(c, "closed_at", None), cutoff)),
        }

    return {
        "generated_at_utc": now.isoformat().replace("+00:00", "Z"),
        "daily": _bucket(day_cutoff),
        "weekly": _bucket(week_cutoff),
        "top_cves": [str(getattr(v, "cve_id", "")) for v in vulns[:5] if getattr(v, "cve_id", "")],
        "top_malware": [str(getattr(m, "name", "")) for m in malware[:5] if getattr(m, "name", "")],
        "top_actors": [str(getattr(a, "name", "")) for a in actors[:5] if getattr(a, "name", "")],
    }
