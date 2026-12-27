from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import get_auth_db_session, get_current_session
from app.modules.hunting.schema_tools import (
    INTERNAL_SEARCH_SOURCES,
    RELATIONSHIP_EDGES_21,
    validate_hunt_case_payload,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.sources.catalog_60 import load_sources_catalog_60


class _EmptyScalarResult:
    def all(self) -> list[object]:
        return []


class _EmptyExecResult:
    def scalars(self) -> _EmptyScalarResult:
        return _EmptyScalarResult()


class _DummyDbSession:
    def execute(self, *_args: object, **_kwargs: object) -> _EmptyExecResult:
        return _EmptyExecResult()

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None


def _make_client(*, role: str = "analyst", db: Any = None) -> TestClient:
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="x",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-v24b"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    if db is not None:
        app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app)


def test_sources_catalog_60_loader() -> None:
    items = load_sources_catalog_60()
    assert len(items) == 60
    tier1 = [i for i in items if i.get("tier") == "tier1"]
    assert len(tier1) == 24
    assert all(str(i.get("source_id", "")).startswith("SRC-") for i in items)


def test_sources_catalog_60_export_csv_endpoint() -> None:
    client = _make_client(db=_DummyDbSession())
    resp = client.get("/api/v1/sources/catalog-60/export.csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    lines = resp.text.strip().splitlines()
    assert lines[0] == "source_name,url,category,region,rss,api,priority"
    assert len(lines) == 61


def test_validate_hunt_case_payload() -> None:
    valid = {
        "case_code": "TNX-HUNT-2026-0001",
        "title": "Sample Hunt",
        "status": "open",
        "classification": "tlp_amber",
        "nodes": [],
        "edges": [],
    }
    assert validate_hunt_case_payload(valid) == []

    invalid = {"title": "Missing required keys", "status": "bogus"}
    errors = validate_hunt_case_payload(invalid)
    assert len(errors) >= 4


def test_hunting_schema_meta_and_summaries() -> None:
    assert len(RELATIONSHIP_EDGES_21) == 21
    assert len(INTERNAL_SEARCH_SOURCES) == 8

    client = _make_client(db=_DummyDbSession())
    meta = client.get("/api/v1/hunting/schema-meta")
    assert meta.status_code == 200
    data = meta.json()
    assert len(data["relationship_edges"]) == 21
    assert len(data["internal_search_sources"]) == 8

    summaries = client.get("/api/v1/hunting/summaries")
    assert summaries.status_code == 200
    sdata = summaries.json()
    assert "daily" in sdata and "weekly" in sdata

    bad = client.post("/api/v1/hunting/validate-export", json={"status": "invalid"})
    assert bad.status_code == 422


def test_reports_templates_grouped_4_levels() -> None:
    client = _make_client(db=_DummyDbSession())
    resp = client.get("/api/v1/reports/templates/grouped")
    assert resp.status_code == 200
    data = resp.json()
    for level in ("Strategic", "Operational", "Tactical", "Technical"):
        assert level in data
        assert isinstance(data[level], list)
        assert len(data[level]) > 0
