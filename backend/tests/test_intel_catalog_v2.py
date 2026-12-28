from __future__ import annotations

import json
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[1] / "app" / "data"
SOURCE_V2_PATH = DATA_DIR / "source_catalog_v2.json"
INTEL_V2_PATH = DATA_DIR / "intel_catalog_v2.json"

ALLOWED_CAPS = {
    "action_feed",
    "ioc_enrichment",
    "passive_dns",
    "sandbox",
    "exploit_intel",
    "ttp_graph",
    "exposure",
    "detection_rules",
    "brand_abuse",
}
ALLOWED_SCOPES = {"india", "global", "regional"}
ALLOWED_MODES = {
    "rss_or_api",
    "enrichment_only",
    "api_gated_enrichment",
    "repo_sync",
    "manual_or_api_gated",
}


def test_intel_catalog_v2_integrity_and_deduplication() -> None:
    src_v2 = json.loads(SOURCE_V2_PATH.read_text(encoding="utf-8"))
    intel = json.loads(INTEL_V2_PATH.read_text(encoding="utf-8"))

    assert intel["schema_version"] == "2.0"
    items = intel["items"]
    assert intel["total"] == len(items)
    assert len(items) >= len(src_v2)

    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    for item in items:
        assert item["id"] not in seen_ids
        assert item["canonical_key"] not in seen_keys
        seen_ids.add(item["id"])
        seen_keys.add(item["canonical_key"])

        assert item["url"].startswith("https://")
        assert isinstance(item["tiers"], list)
        assert isinstance(item["hunting_categories"], list)
        assert isinstance(item["capabilities"], list) and len(item["capabilities"]) >= 1
        assert set(item["capabilities"]).issubset(ALLOWED_CAPS)
        assert item["region_scope"] in ALLOWED_SCOPES
        assert item["ingestion_mode"] in ALLOWED_MODES
        assert item["cache_ttl_seconds"] == 86400
        if 6 in item["tiers"]:
            assert item["pii_prohibited"] is True

    # Ensure every Tier 1-6 entry from source_catalog_v2 is covered in intel_catalog_v2
    covered_names = {i["name"] for i in items}
    missing = [s["name"] for s in src_v2 if s["name"] not in covered_names]
    assert not missing, f"Missing source_catalog_v2 entries: {missing}"
