from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    IntelligenceItem,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.ai_assistant import query_intel_router
from app.modules.auth.dependencies import get_auth_db_session, get_current_session
from app.modules.security.crypto import hash_token_sha256


class _ScalarRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarRes:
        return _ScalarRes(self._rows)


class _QueryIntelDB:
    def __init__(self) -> None:
        now = datetime.now(UTC)
        self.intel = [
            IntelligenceItem(
                id=uuid4(),
                organization_id=None,
                title="India banking phishing wave detected",
                summary="Targeted campaign affecting Indian institutions",
                severity_hint="critical",
                region="india",
                collected_at=now,
            )
        ]
        self.advisories = [
            CertInAdvisory(
                id=uuid4(),
                organization_id=None,
                title="CERT-In Advisory CIVN-2026-0001",
                summary="Critical vulnerability advisory",
                severity="critical",
                collected_at=now,
            )
        ]
        self.iocs = [
            IOC(
                id=uuid4(),
                organization_id=uuid4(),
                ioc_type="ipv4",
                raw_value="198.51.100.42",
                normalized_value="198.51.100.42",
                defanged_value="198[.]51[.]100[.]42",
                severity="critical",
                description="Observed C2 host",
                created_at=now,
            )
        ]
        self.campaigns = [
            Campaign(
                id=uuid4(),
                organization_id=None,
                name="Operation Lotus Phish",
                description="Recent phishing campaign",
                created_at=now,
            )
        ]

    def execute(self, stmt: Any) -> _ExecRes:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        if entity is IntelligenceItem:
            return _ExecRes(self.intel)
        if entity is CertInAdvisory:
            return _ExecRes(self.advisories)
        if entity is IOC:
            return _ExecRes(self.iocs)
        if entity is Campaign:
            return _ExecRes(self.campaigns)
        return _ExecRes([])


def test_query_intel_offline_returns_structured_matches(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _QueryIntelDB()
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email="analyst@threatnex.local",
        display_name="Analyst",
        password_hash="x",
        role="analyst",
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    monkeypatch.setattr(query_intel_router, "set_tenant_context", lambda *_a, **_kw: None)

    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)

    client = TestClient(app)
    resp = client.post(
        "/api/v1/ai/query-intel",
        json={"query": "Today's India critical CERT-In news", "limit": 12},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "offline_deterministic_intel_search"
    assert body["parsed_hints"]["region"] == "india"
    assert body["parsed_hints"]["date_label"] == "today"
    assert body["parsed_hints"]["source_hint"] == "certin"
    assert body["parsed_hints"]["severity_hint"] == "critical"
    assert body["total"] >= 2
    types = {r["entity_type"] for r in body["results"]}
    assert "advisory" in types
    assert "intel" in types
