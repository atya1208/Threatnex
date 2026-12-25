from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AuditLog,
    HuntCase,
    IntelRequirement,
    OrgAsset,
    ThreatReport,
    User,
    UserSession,
    WatchlistHit,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256

req_router = importlib.import_module("app.modules.requirements.router")
assets_router = importlib.import_module("app.modules.assets.router")


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarResult:
        return _ScalarResult(self._rows)

    def all(self) -> list[Any]:
        return list(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar_one(self) -> Any:
        return self._rows[0] if self._rows else 0


class _InMemoryV131DB:
    def __init__(self) -> None:
        self.requirements: list[IntelRequirement] = []
        self.assets: list[OrgAsset] = []
        self.hits: list[WatchlistHit] = []
        self.hunt_cases: list[HuntCase] = []
        self.reports: list[ThreatReport] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, IntelRequirement):
            self.requirements.append(obj)
        elif isinstance(obj, OrgAsset):
            self.assets.append(obj)
        elif isinstance(obj, WatchlistHit):
            self.hits.append(obj)
        elif isinstance(obj, HuntCase):
            self.hunt_cases.append(obj)
        elif isinstance(obj, ThreatReport):
            self.reports.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def refresh(self, _obj: Any) -> None:
        pass

    def delete(self, obj: Any) -> None:
        if obj in self.requirements:
            self.requirements.remove(obj)
        elif obj in self.assets:
            self.assets.remove(obj)

    def execute(self, stmt: Any, params: Any = None) -> _ExecResult:
        if params is not None and not hasattr(stmt, "column_descriptions"):
            return _ExecResult([])
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        pdict = stmt.compile().params
        stmt_str = str(stmt).lower()

        def _filter(rows: list[Any]) -> list[Any]:
            out = list(rows)
            for k, v in pdict.items():
                if "organization_id" in k:
                    out = [r for r in out if getattr(r, "organization_id", None) == v]
                elif k.startswith("id_") or k == "id":
                    out = [r for r in out if getattr(r, "id", None) == v]
                elif "dedup_hash" in k:
                    out = [r for r in out if getattr(r, "dedup_hash", None) == v]
                elif "geo_tier" in k:
                    out = [r for r in out if getattr(r, "geo_tier", None) == v]
                elif "triage_status" in k:
                    out = [r for r in out if getattr(r, "triage_status", None) == v]
                elif "asset_id" in k:
                    out = [r for r in out if getattr(r, "asset_id", None) == v]
            return out

        if "count(" in stmt_str:
            if "intel_requirements" in stmt_str:
                return _ExecResult([len(_filter(self.requirements))])
            if "org_assets" in stmt_str:
                return _ExecResult([len(_filter(self.assets))])
            return _ExecResult([0])
        if entity is IntelRequirement:
            return _ExecResult(_filter(self.requirements))
        if entity is OrgAsset:
            return _ExecResult(_filter(self.assets))
        if entity is WatchlistHit:
            return _ExecResult(_filter(self.hits))
        if entity is HuntCase:
            return _ExecResult(_filter(self.hunt_cases))
        if entity is ThreatReport:
            return _ExecResult(_filter(self.reports))
        return _ExecResult([])


def _build_client(db: _InMemoryV131DB, user: User, csrf_plain: str = "csrf-ok") -> TestClient:
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash="sess-hash",
        csrf_token_hash=hash_token_sha256(csrf_plain),
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app)


def test_v131_requirements_geo_tier_links_watchlist_dedup_and_rbac(monkeypatch: Any) -> None:
    db = _InMemoryV131DB()
    monkeypatch.setattr(req_router, "_bind_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(assets_router, "_bind_context", lambda *_a, **_kw: None)

    org_a, org_b = uuid4(), uuid4()
    analyst_a = User(
        id=uuid4(), organization_id=org_a, email="a@orga.local", role="analyst", is_active=True
    )
    other_a = User(
        id=uuid4(), organization_id=org_a, email="o@orga.local", role="analyst", is_active=True
    )
    viewer_a = User(
        id=uuid4(), organization_id=org_a, email="v@orga.local", role="viewer", is_active=True
    )
    admin_b = User(
        id=uuid4(), organization_id=org_b, email="b@orgb.local", role="admin", is_active=True
    )

    priv_case = HuntCase(
        id=uuid4(),
        organization_id=org_a,
        case_code="HUNT-PRIV",
        title="Private Hunt",
        owner_user_id=analyst_a.id,
        visibility="private",
    )
    db.add(priv_case)

    client_a = _build_client(db, analyst_a, "csrf-a")
    client_other = _build_client(db, other_a, "csrf-o")
    client_viewer = _build_client(db, viewer_a, "csrf-v")
    client_b = _build_client(db, admin_b, "csrf-b")

    # 1. Create PIR with P1_INDIA and linked private HuntCase (owner succeeds)
    r_ok = client_a.post(
        "/api/v1/requirements",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={
            "requirement_type": "pir",
            "title": "Monitor Indian BFSI threats",
            "question": "Are banking portals actively targeted?",
            "priority": "critical",
            "geo_tier": "P1_INDIA",
            "linked_hunt_case_id": str(priv_case.id),
        },
    )
    assert r_ok.status_code == 201
    assert r_ok.json()["geo_tier"] == "P1_INDIA"
    assert r_ok.json()["linked_hunt_case_id"] == str(priv_case.id)

    # Other user in same org cannot link private HuntCase (404, no existence leak)
    r_priv = client_other.post(
        "/api/v1/requirements",
        headers={CSRF_HEADER_NAME: "csrf-o"},
        json={
            "requirement_type": "rfi",
            "title": "Attempt private link",
            "question": "Can I link another analyst private case?",
            "linked_hunt_case_id": str(priv_case.id),
        },
    )
    assert r_priv.status_code == 404

    # Summary includes geo_tier counters
    sum_resp = client_a.get("/api/v1/requirements/summary")
    assert sum_resp.status_code == 200
    assert sum_resp.json()["p1_india_count"] == 1

    # 2. Watchlist asset + idempotent hit dedup
    a_resp = client_a.post(
        "/api/v1/assets",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={
            "asset_type": "domain",
            "value": "portal.example.gov.in",
            "criticality": "crown_jewel",
            "geo_tier": "P1_INDIA",
        },
    )
    assert a_resp.status_code == 201
    asset_id = a_resp.json()["id"]
    src_id = str(uuid4())

    hit1 = client_a.post(
        "/api/v1/assets/hits",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={
            "asset_id": asset_id,
            "source_type": "certin_advisory",
            "source_id": src_id,
            "matched_term": "portal[.]example[.]gov[.]in",
            "geo_tier": "P1_INDIA",
        },
    )
    hit2 = client_a.post(
        "/api/v1/assets/hits",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={
            "asset_id": asset_id,
            "source_type": "certin_advisory",
            "source_id": src_id,
            "matched_term": "portal[.]example[.]gov[.]in",
            "geo_tier": "P1_INDIA",
        },
    )
    assert hit1.status_code == 201 and hit2.status_code == 201
    assert hit1.json()["id"] == hit2.json()["id"]
    assert len(client_a.get("/api/v1/assets/hits?geo_tier=P1_INDIA").json()) == 1

    # 3. Cross-org RLS isolation on watchlist_hits
    assert client_b.get("/api/v1/assets/hits").json() == []

    # 4. Viewer 403 on mutations
    assert (
        client_viewer.post(
            "/api/v1/requirements",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={
                "requirement_type": "pir",
                "title": "Blocked viewer PIR",
                "question": "Should fail with 403.",
            },
        ).status_code
        == 403
    )
    assert (
        client_viewer.post(
            "/api/v1/assets/hits",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={
                "asset_id": asset_id,
                "source_type": "ioc",
                "source_id": src_id,
                "matched_term": "test[.]example",
            },
        ).status_code
        == 403
    )

    # 5. Redacted audit logs emitted
    actions = {a.action for a in db.audits}
    assert {"requirement.created", "asset.created", "watchlist_hit.recorded"}.issubset(actions)
