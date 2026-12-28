from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Response

from app.db.models import User, UserSession
from app.modules.iocs.validator import neutralize_csv_cell
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/sources/catalog-60", tags=["60-Source Curated TIP Catalog"])

CATALOG_PATH = Path(__file__).resolve().parents[2] / "data" / "sources_catalog_60.json"


def _normalize_region_scope(raw_region: str | None) -> str:
    reg = (raw_region or "").strip().lower()
    if reg in {"india", "in", "south_asia"}:
        return "India"
    if reg in {"both", "india+global", "global+india"}:
        return "Both"
    return "Global"


def load_sources_catalog_60() -> list[dict[str, Any]]:
    """Load the authoritative 60-source curated free CTI catalog with normalized metadata."""
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("sources_catalog_60.json must contain a JSON array.")
    enriched: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        scope = item.get("region_scope") or _normalize_region_scope(item.get("region"))
        enriched.append(
            {
                **item,
                "region_scope": scope,
                "region_tag": str(item.get("region") or scope).lower(),
                "polling_interval": item.get("polling_interval")
                or item.get("update_frequency")
                or "daily",
                "trust_score": int(item.get("trust_score") or 3),
            }
        )
    return enriched


@router.get("")
def get_catalog_60(
    region_scope: str | None = Query(default=None),  # noqa: B008
    tier: str | None = Query(default=None),  # noqa: B008
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    items = load_sources_catalog_60()
    if region_scope:
        norm = region_scope.strip().capitalize()
        items = [
            i for i in items if i.get("region_scope") == norm or i.get("region_scope") == "Both"
        ]
    if tier:
        t_norm = tier.strip().lower()
        items = [i for i in items if str(i.get("tier", "")).lower() == t_norm]
    return {
        "total": len(items),
        "tier1_count": sum(1 for i in items if i.get("tier") == "tier1"),
        "tier2_count": sum(1 for i in items if i.get("tier") == "tier2"),
        "tier3_count": sum(1 for i in items if i.get("tier") == "tier3"),
        "india_count": sum(1 for i in items if i.get("region_scope") in {"India", "Both"}),
        "global_count": sum(1 for i in items if i.get("region_scope") in {"Global", "Both"}),
        "items": items,
    }


@router.get("/export.csv")
def export_catalog_60_csv(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> Response:
    items = load_sources_catalog_60()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source_name", "url", "category", "region", "rss", "api", "priority"])
    for item in items:
        writer.writerow(
            [
                neutralize_csv_cell(item.get("name", "")),
                neutralize_csv_cell(item.get("url", "")),
                neutralize_csv_cell(item.get("category", "")),
                neutralize_csv_cell(item.get("region", "")),
                neutralize_csv_cell(str(bool(item.get("rss", False))).lower()),
                neutralize_csv_cell(str(bool(item.get("api", False))).lower()),
                neutralize_csv_cell(item.get("priority", "")),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="threatnex-sources-catalog-60.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )
