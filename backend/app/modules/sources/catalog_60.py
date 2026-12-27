from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Response

from app.db.models import User, UserSession
from app.modules.iocs.validator import neutralize_csv_cell
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/sources/catalog-60", tags=["60-Source Curated TIP Catalog"])

CATALOG_PATH = Path(__file__).resolve().parents[2] / "data" / "sources_catalog_60.json"


def load_sources_catalog_60() -> list[dict[str, Any]]:
    """Load the authoritative 60-source curated free CTI catalog from disk."""
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("sources_catalog_60.json must contain a JSON array.")
    return raw


@router.get("")
def get_catalog_60(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    items = load_sources_catalog_60()
    return {
        "total": len(items),
        "tier1_count": sum(1 for i in items if i.get("tier") == "tier1"),
        "tier2_count": sum(1 for i in items if i.get("tier") == "tier2"),
        "tier3_count": sum(1 for i in items if i.get("tier") == "tier3"),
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
