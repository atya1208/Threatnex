from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query

from app.db.models import User, UserSession
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/sources/catalog-v2", tags=["6-Tier Authoritative Source Catalog v2"])

CATALOG_V2_PATH = Path(__file__).resolve().parents[2] / "data" / "source_catalog_v2.json"

ALLOWED_REGION_SCOPES: frozenset[str] = frozenset({"india", "global", "regional"})
ALLOWED_INGESTION_MODES: frozenset[str] = frozenset(
    {"rss_or_api", "enrichment_only", "manual_or_api_gated", "ops_context"}
)
ALLOWED_TIERS: frozenset[int] = frozenset({1, 2, 3, 4, 5, 6})


def validate_source_catalog_v2(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate structural integrity, PII policy, and uniqueness of the v2 source catalog."""
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    for item in items:
        src_id = str(item.get("id", "")).strip()
        name = str(item.get("name", "")).strip()
        tier = item.get("tier")
        url = str(item.get("url", "")).strip()
        region_scope = str(item.get("region_scope", "")).strip()
        mode = str(item.get("ingestion_mode", "")).strip()
        ttl = item.get("raw_ttl_hours")

        if not src_id or src_id in seen_ids:
            raise ValueError(f"Invalid or duplicate source id: {src_id!r}")
        if not name or name in seen_names:
            raise ValueError(f"Invalid or duplicate source name: {name!r}")
        if tier not in ALLOWED_TIERS:
            raise ValueError(f"Invalid tier {tier!r} for {src_id}")
        if not url.startswith("https://"):
            raise ValueError(f"Source URL must use https:// for {src_id}")
        if region_scope not in ALLOWED_REGION_SCOPES:
            raise ValueError(f"Invalid region_scope {region_scope!r} for {src_id}")
        if mode not in ALLOWED_INGESTION_MODES:
            raise ValueError(f"Invalid ingestion_mode {mode!r} for {src_id}")
        if tier == 4 and ttl not in {48, 72}:
            raise ValueError(f"Tier 4 source {src_id} must set raw_ttl_hours to 48 or 72")
        if tier == 6 and item.get("pii_prohibited") is not True:
            raise ValueError(f"Tier 6 source {src_id} must set pii_prohibited=true")

        seen_ids.add(src_id)
        seen_names.add(name)
    return items


def load_source_catalog_v2() -> list[dict[str, Any]]:
    """Idempotently load and validate the 6-tier authoritative source catalog."""
    raw = json.loads(CATALOG_V2_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("source_catalog_v2.json must contain a JSON array.")
    return validate_source_catalog_v2(raw)


@router.get("")
def get_catalog_v2(
    tier: int | None = Query(default=None, ge=1, le=6),  # noqa: B008
    region_scope: str | None = Query(default=None),  # noqa: B008
    ingestion_mode: str | None = Query(default=None),  # noqa: B008
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    """Return the validated 6-tier source catalog with tier, region, and ingestion-mode counts."""
    items = load_source_catalog_v2()
    if tier is not None:
        items = [i for i in items if i["tier"] == tier]
    if region_scope:
        norm_region = region_scope.strip().lower()
        items = [i for i in items if i["region_scope"] == norm_region]
    if ingestion_mode:
        norm_mode = ingestion_mode.strip().lower()
        items = [i for i in items if i["ingestion_mode"] == norm_mode]

    tier_counts = {f"tier_{t}": sum(1 for i in items if i["tier"] == t) for t in range(1, 7)}
    mode_counts = dict(sorted(Counter(str(i["ingestion_mode"]) for i in items).items()))
    region_counts = dict(sorted(Counter(str(i["region_scope"]) for i in items).items()))

    return {
        "total": len(items),
        "tier_counts": tier_counts,
        "ingestion_mode_counts": mode_counts,
        "region_counts": region_counts,
        "items": items,
    }
