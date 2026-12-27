from __future__ import annotations

import os
import re
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import IOC, Campaign, User, UserSession, Vulnerability
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/wazuh", tags=["Wazuh Connector & Auto-Correlation"])

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def get_wazuh_status() -> dict[str, Any]:
    """Read env-only Wazuh configuration without ever exposing credentials."""
    manager_url = os.getenv("WAZUH_MANAGER_URL", "").strip()
    indexer_url = os.getenv("WAZUH_INDEXER_URL", "").strip()
    configured = bool(manager_url or indexer_url)
    if not configured:
        return {
            "configured": False,
            "status": "not_configured",
            "badge": "Not Configured",
            "message": (
                "No Wazuh Manager or Indexer URL configured. Set WAZUH_MANAGER_URL / "
                "WAZUH_INDEXER_URL in server environment to enable live alert sync."
            ),
        }
    return {
        "configured": True,
        "status": "configured",
        "badge": "Configured",
        "manager_configured": bool(manager_url),
        "indexer_configured": bool(indexer_url),
        "message": "Wazuh connector configured (env-only credentials; zero secrets in DB).",
    }


class AutoCorrelateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cves: list[str] = Field(default_factory=list, max_length=50)
    indicators: list[str] = Field(default_factory=list, max_length=50)


@router.get("/status")
def wazuh_status(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    return get_wazuh_status()


@router.post("/correlate")
def auto_correlate_signals(
    payload: AutoCorrelateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    """Cross-correlate CERT-In / CISA KEV CVEs & ThreatFox IOCs against existing DB records."""
    _sess, user = auth
    assert user.organization_id is not None
    org_id = user.organization_id
    set_tenant_context(db, org_id, actor_user_id=user.id, actor_role=user.role)

    norm_cves = {m.upper() for raw in payload.cves for m in _CVE_RE.findall(raw or "")}
    norm_iocs = {
        (raw or "").strip().lower().replace("[.]", ".")
        for raw in payload.indicators
        if (raw or "").strip()
    }

    matches: list[dict[str, Any]] = []

    if norm_cves:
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
        for v in vulns:
            cve_id = str(getattr(v, "cve_id", "") or "").upper()
            if cve_id in norm_cves:
                matches.append(
                    {
                        "match_type": "vulnerability",
                        "label": cve_id,
                        "is_kev": bool(getattr(v, "is_kev", False)),
                        "hunt_route": f"#/hunting-room?seed_type=vulnerability&seed_id={v.id}",
                    }
                )

    if norm_iocs:
        iocs = list(db.execute(select(IOC).where(IOC.organization_id == org_id)).scalars().all())
        for i in iocs:
            val = str(getattr(i, "normalized_value", "") or "").lower()
            if val in norm_iocs:
                matches.append(
                    {
                        "match_type": "ioc",
                        "label": str(getattr(i, "defanged_value", val)),
                        "severity": str(getattr(i, "severity", "medium")),
                        "hunt_route": f"#/hunting-room?seed_type=ioc&seed_id={i.id}",
                    }
                )

        camps = list(
            db.execute(
                select(Campaign).where(
                    or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id)
                )
            )
            .scalars()
            .all()
        )
        for c in camps:
            hay = f"{getattr(c, 'name', '')} {getattr(c, 'description', '')}".lower()
            if any(ind in hay for ind in norm_iocs):
                matches.append(
                    {
                        "match_type": "campaign",
                        "label": str(getattr(c, "name", "Campaign")),
                        "hunt_route": f"#/hunting-room?seed_type=campaign&seed_id={c.id}",
                    }
                )

    return {
        "wazuh": get_wazuh_status(),
        "total_matches": len(matches),
        "matches": matches,
    }
