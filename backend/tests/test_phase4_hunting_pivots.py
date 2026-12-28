from __future__ import annotations

from uuid import uuid4

import pytest

from app.modules.hunting.schemas import HuntCaseCreateRequest
from app.modules.hunting.v2_router import PIVOT_RULES_CATALOG


@pytest.mark.parametrize(
    "seed_type",
    ["ioc", "certin_advisory", "intel_item", "malware", "vulnerability", "threat_actor"],
)
def test_hunt_case_accepts_all_trigger_seed_types(seed_type: str) -> None:
    seed_id = str(uuid4())
    req = HuntCaseCreateRequest(
        title=f"Hunt from {seed_type}",
        seed_entity_type=seed_type,  # type: ignore[arg-type]
        seed_entity_id=seed_id,
        seed_label="example-trigger",
    )
    assert req.seed_entity_type == seed_type
    assert req.seed_entity_id == seed_id


def test_pivot_rules_catalog_has_non_empty_entries() -> None:
    assert len(PIVOT_RULES_CATALOG) >= 5
    for rule in PIVOT_RULES_CATALOG:
        assert rule["rule_id"]
        assert rule["artifact_type"]
        assert rule["title"]
        assert rule["goal"]
