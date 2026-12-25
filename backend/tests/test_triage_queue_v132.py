from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AuditLog, HuntCase, OrgAsset, User, UserSession, WatchlistHit
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256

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


class _InMemoryTriageDB:
    def __init__(self) -> None:
        self.users: list[User] = []
        self.assets: list[OrgAsset] = []
        self.hits: list[WatchlistHit] = []
        self.hunt_cases: list[HuntCase] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, User):
            self.users.append(obj)
        elif isinstance(obj, OrgAsset):
            self.assets.append(obj)
        elif isinstance(obj, WatchlistHit):
            self.hits.append(obj)
        elif isinstance(obj, HuntCase):
            self.hunt_cases.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def execute(self, stmt: Any, params: Any = None) -> _ExecResult:
        if params is not None and not hasattr(stmt, "column_descriptions"):
            return _ExecResult([])
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        pdict = stmt.compile().params

        def _filter(rows: list[Any]) -> list[Any]:
            out = list(rows)
            for k, v in pdict.items():
                if "organization_id" in k:
                    out = [r for r in out if getattr(r, "organization_id", None) == v]
                elif k.startswith("id_") or k == "id":
                    out = [r for r in out if getattr(r, "id", None) == v]
                elif "geo_tier" in k:
                    out = [r for r in out if getattr(r, "geo_tier", None) == v]
                elif "triage_status" in k:
                    out = [r for r in out if getattr(r, "triage_status", None) == v]
            return out

        if "count(" in str(stmt).lower():
            return _ExecResult([len(self.hunt_cases)])
        if entity is User:
            return _ExecResult(_filter(self.users))
        if entity is WatchlistHit:
            return _ExecResult(_filter(self.hits))
        if entity is HuntCase:
            return _ExecResult(_filter(self.hunt_cases))
        if entity is OrgAsset:
            return _ExecResult(_filter(self.assets))
        return _ExecResult([])


def _build_client(db: _InMemoryTriageDB, user: User, csrf: str) -> TestClient:
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash="sess",
        csrf_token_hash=hash_token_sha256(csrf),
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app)


def test_triage_sla_transitions_assignment_promote_and_isolation(monkeypatch: Any) -> None:
    db = _InMemoryTriageDB()
    monkeypatch.setattr(assets_router, "_bind_context", lambda *_a, **_kw: None)
    org_a, org_b = uuid4(), uuid4()
    analyst_a = User(
        id=uuid4(), organization_id=org_a, email="a@orga.local", role="analyst", is_active=True
    )
    viewer_a = User(
        id=uuid4(), organization_id=org_a, email="v@orga.local", role="viewer", is_active=True
    )
    admin_b = User(
        id=uuid4(), organization_id=org_b, email="b@orgb.local", role="admin", is_active=True
    )
    db.add(analyst_a)
    db.add(viewer_a)
    db.add(admin_b)

    now = datetime.now(UTC)
    stale_p1 = WatchlistHit(
        id=uuid4(),
        organization_id=org_a,
        asset_id=uuid4(),
        source_type="certin_advisory",
        source_id=uuid4(),
        matched_term="portal[.]example[.]gov[.]in",
        geo_tier="P1_INDIA",
        triage_status="new",
        dedup_hash="h1" * 32,
        created_at=now - timedelta(hours=6),  # > 4h SLA -> stale
        updated_at=now,
    )
    fresh_p3 = WatchlistHit(
        id=uuid4(),
        organization_id=org_a,
        asset_id=uuid4(),
        source_type="ioc",
        source_id=uuid4(),
        matched_term="global[.]example[.]org",
        geo_tier="P3_GLOBAL",
        triage_status="new",
        dedup_hash="h2" * 32,
        created_at=now - timedelta(hours=2),  # <= 24h SLA -> fresh
        updated_at=now,
    )
    db.add(stale_p1)
    db.add(fresh_p3)

    ca = _build_client(db, analyst_a, "csrf-a")
    cv = _build_client(db, viewer_a, "csrf-v")
    cb = _build_client(db, admin_b, "csrf-b")

    # 1. SLA & summary + stale_only filter + priority sort
    sum_resp = ca.get("/api/v1/assets/hits/summary")
    assert sum_resp.status_code == 200
    assert sum_resp.json()["stale_count"] == 1
    assert sum_resp.json()["p1_india_count"] == 1

    stale_list = ca.get("/api/v1/assets/hits?stale_only=true").json()
    assert len(stale_list) == 1 and stale_list[0]["id"] == str(stale_p1.id)
    assert stale_list[0]["sla_target_hours"] == 4 and stale_list[0]["is_stale"] is True

    all_list = ca.get("/api/v1/assets/hits").json()
    assert all_list[0]["geo_tier"] == "P1_INDIA"

    # 2. Valid transition + assignment + cross-org assignee rejected
    assert (
        ca.patch(
            f"/api/v1/assets/hits/{stale_p1.id}",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={"triage_status": "triaging", "assigned_user_id": str(analyst_a.id)},
        ).status_code
        == 200
    )
    assert (
        ca.patch(
            f"/api/v1/assets/hits/{stale_p1.id}",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={"assigned_user_id": str(admin_b.id)},
        ).status_code
        == 404
    )

    # 3. One-click promote creates HuntCase & sets escalated
    promo = ca.post(
        f"/api/v1/assets/hits/{stale_p1.id}/promote-to-hunt",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={},
    )
    assert promo.status_code == 200
    assert promo.json()["created"] is True
    assert promo.json()["triage_status"] == "escalated"

    # Duplicate promote -> 409; reuse_existing=True -> safe reuse
    assert (
        ca.post(
            f"/api/v1/assets/hits/{stale_p1.id}/promote-to-hunt",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={},
        ).status_code
        == 409
    )
    reused = ca.post(
        f"/api/v1/assets/hits/{stale_p1.id}/promote-to-hunt",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={"reuse_existing": True},
    )
    assert reused.status_code == 200 and reused.json()["reused"] is True

    # Analyst cannot reopen escalated hit (409)
    assert (
        ca.patch(
            f"/api/v1/assets/hits/{stale_p1.id}",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={"triage_status": "new"},
        ).status_code
        == 409
    )

    # 4. Cross-org isolation & viewer 403
    assert cb.get("/api/v1/assets/hits").json() == []
    assert (
        cv.patch(
            f"/api/v1/assets/hits/{fresh_p3.id}",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={"triage_status": "dismissed"},
        ).status_code
        == 403
    )
    assert (
        cv.post(
            f"/api/v1/assets/hits/{fresh_p3.id}/promote-to-hunt",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={},
        ).status_code
        == 403
    )

    # 5. Redacted audit logs emitted
    actions = {a.action for a in db.audits}
    assert {"watchlist_hit.triaged", "watchlist_hit.promoted_to_hunt"}.issubset(actions)
