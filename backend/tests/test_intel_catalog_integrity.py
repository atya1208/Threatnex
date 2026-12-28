from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

CATALOG_PATH = Path(__file__).resolve().parents[1] / "app" / "data" / "intel_catalog_v2.json"
_ID_RE = re.compile(r"^INTEL-V2-(\d{3,})$")


def _append_catalog_entries(
    catalog_path: Path, new_entries: list[dict[str, Any]]
) -> dict[str, Any]:
    data = json.loads(catalog_path.read_text(encoding="utf-8"))
    existing_ids = {item["id"] for item in data["items"]}
    existing_keys = {item["canonical_key"] for item in data["items"]}
    for entry in new_entries:
        if entry["id"] in existing_ids:
            raise ValueError(f"Duplicate id: {entry['id']}")
        if entry["canonical_key"] in existing_keys:
            raise ValueError(f"Duplicate canonical_key: {entry['canonical_key']}")
        existing_ids.add(entry["id"])
        existing_keys.add(entry["canonical_key"])
        data["items"].append(entry)
    data["total"] = len(data["items"])
    catalog_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def test_intel_catalog_ordering_uniqueness_and_9_categories() -> None:
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    items = data["items"]
    assert data["total"] == len(items)
    assert len(items) >= 158

    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    nums: list[int] = []
    for item in items:
        match = _ID_RE.match(item["id"])
        assert match is not None, f"Invalid ID format: {item['id']}"
        nums.append(int(match.group(1)))
        assert item["id"] not in seen_ids
        assert item["canonical_key"] not in seen_keys
        seen_ids.add(item["id"])
        seen_keys.add(item["canonical_key"])

    assert nums == sorted(nums)
    assert nums[:149] == list(range(1, 150))

    categories = {c for item in items for c in item.get("hunting_categories", [])}
    assert set(range(1, 10)).issubset(categories)


def test_intel_catalog_non_url_fields_have_no_raw_http_links() -> None:
    data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    for item in data["items"]:
        for key, value in item.items():
            if key == "url":
                assert value.startswith("https://")
                continue
            if isinstance(value, str):
                lower = value.lower()
                assert "http://" not in lower, f"Raw http:// in {item['id']}.{key}"
                assert "https://" not in lower, f"Raw https:// in {item['id']}.{key}"


def test_non_destructive_append_preserves_prior_and_rejects_duplicates(
    tmp_path: Path,
) -> None:
    copy_path = tmp_path / "intel_catalog_v2.json"
    original_raw = CATALOG_PATH.read_text(encoding="utf-8")
    copy_path.write_text(original_raw, encoding="utf-8")
    prior_items = json.loads(original_raw)["items"]

    # Reject duplicate ID
    with pytest.raises(ValueError, match="Duplicate id"):
        _append_catalog_entries(
            copy_path,
            [
                {
                    "id": "INTEL-V2-001",
                    "canonical_key": "k:newunique",
                    "name": "Duplicate Test",
                    "url": "https://example.org/",
                }
            ],
        )

    # Valid append preserves prior items byte-for-byte in structure
    updated = _append_catalog_entries(
        copy_path,
        [
            {
                "id": "INTEL-V2-159",
                "canonical_key": "k:tmpvalidationentry",
                "name": "Temp Validation Entry",
                "url": "https://example.org/",
            }
        ],
    )
    assert updated["total"] == len(prior_items) + 1
    assert updated["items"][: len(prior_items)] == prior_items
