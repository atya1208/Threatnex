from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LICENSING_DIR = REPO_ROOT / "docs" / "licensing"
WORKFLOW_DOC = LICENSING_DIR / "PRODUCT-LICENSING-WORKFLOW.md"
REGISTER_DOC = LICENSING_DIR / "FEED-TERMS-REGISTER.md"
DATA_DIR = REPO_ROOT / "backend" / "app" / "data"

_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
)


def test_licensing_docs_exist_and_are_clean() -> None:
    assert WORKFLOW_DOC.is_file()
    assert REGISTER_DOC.is_file()

    workflow_text = WORKFLOW_DOC.read_text(encoding="utf-8")
    register_text = REGISTER_DOC.read_text(encoding="utf-8")

    for term in ("Hosted SaaS", "Single-Tenant", "On-Prem", "BYO-Key", "Ed25519"):
        assert term in workflow_text

    for term in ("pii_prohibited: true", "48–72", "86400"):
        assert term in register_text

    for pattern in _SECRET_PATTERNS:
        assert not pattern.search(workflow_text)
        assert not pattern.search(register_text)


def test_feed_terms_register_matches_catalog_counts() -> None:
    src_v2 = json.loads((DATA_DIR / "source_catalog_v2.json").read_text(encoding="utf-8"))
    intel_v2 = json.loads((DATA_DIR / "intel_catalog_v2.json").read_text(encoding="utf-8"))
    register_text = REGISTER_DOC.read_text(encoding="utf-8")

    assert f"**{len(src_v2)}**" in register_text
    assert f"**{intel_v2['total']}**" in register_text
