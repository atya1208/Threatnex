from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

CATALOG_PATH = Path(__file__).resolve().parents[1] / "app" / "data" / "source_catalog_v2.json"
_ID_RE = re.compile(r"^SRC-V2-(\d{3,})$")
_EXPECTED_TIERS = {1: 20, 2: 30, 3: 7, 4: 14, 5: 16, 6: 5}
_ALLOWED_SCOPES = {"india", "global", "regional"}
_ALLOWED_MODES = {"rss_or_api", "enrichment_only", "manual_or_api_gated", "ops_context"}


def _append_source_entries(
    catalog_path: Path, new_entries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = json.loads(catalog_path.read_text(encoding="utf-8"))
    seen_ids = {item["id"] for item in items}
    seen_names = {item["name"] for item in items}
    for entry in new_entries:
        if entry["id"] in seen_ids:
            raise ValueError(f"Duplicate id: {entry['id']}")
        if entry["name"] in seen_names:
            raise ValueError(f"Duplicate name: {entry['name']}")
        seen_ids.add(entry["id"])
        seen_names.add(entry["name"])
        items.append(entry)
    catalog_path.write_text(json.dumps(items, indent=2) + "\n", encoding="utf-8")
    return items


def test_source_catalog_baseline_count_tiers_and_ordering() -> None:
    items: list[dict[str, Any]] = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert len(items) == 92
    assert dict(sorted(Counter(i["tier"] for i in items).items())) == _EXPECTED_TIERS

    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    nums: list[int] = []
    for item in items:
        match = _ID_RE.match(item["id"])
        assert match is not None, f"Invalid ID pattern: {item['id']}"
        nums.append(int(match.group(1)))
        assert item["id"] not in seen_ids
        assert item["name"] not in seen_names
        seen_ids.add(item["id"])
        seen_names.add(item["name"])

    assert nums == list(range(1, 93))


def test_source_catalog_policy_and_defanging_hygiene() -> None:
    items: list[dict[str, Any]] = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    for item in items:
        assert item["region_scope"] in _ALLOWED_SCOPES
        assert item["ingestion_mode"] in _ALLOWED_MODES
        if item["tier"] == 4:
            assert item["raw_ttl_hours"] in {48, 72}
        if item["tier"] == 6:
            assert item["pii_prohibited"] is True

        for key, value in item.items():
            if key == "url":
                assert value.startswith("https://")
                continue
            if isinstance(value, str):
                lower = value.lower()
                assert "http://" not in lower, f"Raw http:// in {item['id']}.{key}"
                assert "https://" not in lower, f"Raw https:// in {item['id']}.{key}"


def test_source_catalog_non_destructive_append(tmp_path: Path) -> None:
    copy_path = tmp_path / "source_catalog_v2.json"
    original_raw = CATALOG_PATH.read_text(encoding="utf-8")
    copy_path.write_text(original_raw, encoding="utf-8")
    prior = json.loads(original_raw)

    with pytest.raises(ValueError, match="Duplicate id"):
        _append_source_entries(copy_path, [{"id": "SRC-V2-001", "name": "Unique Probe"}])

    with pytest.raises(ValueError, match="Duplicate name"):
        _append_source_entries(copy_path, [{"id": "SRC-V2-093", "name": "CERT-In"}])

    updated = _append_source_entries(
        copy_path,
        [
            {
                "id": "SRC-V2-093",
                "name": "Tmp Validation Feed",
                "tier": 5,
                "url": "https://example.org/",
            }
        ],
    )
    assert len(updated) == 93
    assert updated[:92] == prior
