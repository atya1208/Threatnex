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
    ShiftHandover,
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

handovers_router = importlib.import_module("app.modules.handovers.router")


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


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


class _InMemoryHandoverDB:
    def __init__(self) -> None:
        self.handovers: list[ShiftHandover] = []
        self.hits: list[WatchlistHit] = []
        self.reqs: list[IntelRequirement] = []
        self.cases: list[HuntCase] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, ShiftHandover):
            self.handovers.append(obj)
        elif isinstance(obj, WatchlistHit):
            self.hits.append(obj)
        elif isinstance(obj, IntelRequirement):
            self.reqs.append(obj)
        elif isinstance(obj, HuntCase):
            self.cases.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def refresh(self, _obj: Any) -> None:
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
                elif "carried_over_from_id" in k:
                    out = [r for r in out if getattr(r, "carried_over_from_id", None) == v]
                elif "status" in k:
                    out = [r for r in out if getattr(r, "status", None) == v]
            return out

        if "count(" in str(stmt).lower():
            return _ExecResult([len(_filter(self.handovers))])
        if entity is ShiftHandover:
            return _ExecResult(_filter(self.handovers))
        if entity is WatchlistHit:
            return _ExecResult(_filter(self.hits))
        if entity is IntelRequirement:
            return _ExecResult(_filter(self.reqs))
        if entity is HuntCase:
            return _ExecResult(_filter(self.cases))
        return _ExecResult([])


def _build_client(db: _InMemoryHandoverDB, user: User, csrf: str) -> TestClient:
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


def test_handover_geo_summary_carryover_immutability_and_rbac(monkeypatch: Any) -> None:
    db = _InMemoryHandoverDB()
    monkeypatch.setattr(handovers_router, "_bind_context", lambda *_a, **_kw: None)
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

    now = datetime.now(UTC)
    db.add(
        WatchlistHit(
            id=uuid4(),
            organization_id=org_a,
            asset_id=uuid4(),
            source_type="certin_advisory",
            source_id=uuid4(),
            matched_term="portal[.]example[.]gov[.]in",
            geo_tier="P1_INDIA",
            triage_status="new",
            dedup_hash="a" * 64,
            created_at=now - timedelta(hours=8),  # stale (>4h)
            updated_at=now,
        )
    )
    db.add(
        HuntCase(
            id=uuid4(),
            organization_id=org_a,
            case_code="HUNT-PRIV",
            title="Private",
            status="open",
            owner_user_id=other_a.id,
            visibility="private",
        )
    )
    db.add(
        HuntCase(
            id=uuid4(),
            organization_id=org_a,
            case_code="HUNT-ORG",
            title="Shared",
            status="open",
            owner_user_id=other_a.id,
            visibility="org_wide",
        )
    )

    ca = _build_client(db, analyst_a, "csrf-a")
    cv = _build_client(db, viewer_a, "csrf-v")
    cb = _build_client(db, admin_b, "csrf-b")

    # 1. Create draft handover -> geo_tier_summary counts P1_INDIA + stale, excludes private case
    created = ca.post(
        "/api/v1/handovers",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={
            "shift_label": "Day Shift",
            "summary": "Monitoring active P1 India banking alerts.",
            "open_actions": ["Review stale P1 hit"],
        },
    )
    assert created.status_code == 201
    h1_id = created.json()["id"]
    geo = created.json()["geo_tier_summary"]
    assert geo["P1_INDIA"] == 1
    assert geo["stale_hit_count"] == 1
    assert geo["open_hunt_cases_count"] == 1  # excludes private HuntCase!

    # 2. Sign off -> immutable (PATCH returns 409)
    signed = ca.post(f"/api/v1/handovers/{h1_id}/sign-off", headers={CSRF_HEADER_NAME: "csrf-a"})
    assert signed.status_code == 200 and signed.json()["status"] == "signed_off"
    assert (
        ca.patch(
            f"/api/v1/handovers/{h1_id}",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={"summary": "Attempted overwrite of signed sitrep"},
        ).status_code
        == 409
    )

    # 3. Carryover creates new draft linked via carried_over_from_id
    co1 = ca.post(
        "/api/v1/handovers/carryover",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={},
    )
    assert co1.status_code == 201
    assert co1.json()["carried_over_from_id"] == h1_id
    assert "Review stale P1 hit" in co1.json()["open_actions"]

    # Duplicate carryover blocked (409); force_new=True succeeds
    assert (
        ca.post(
            "/api/v1/handovers/carryover",
            headers={CSRF_HEADER_NAME: "csrf-a"},
            json={},
        ).status_code
        == 409
    )
    co2 = ca.post(
        f"/api/v1/handovers/{h1_id}/carryover",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={"force_new": True},
    )
    assert co2.status_code == 201 and co2.json()["carried_over_from_id"] == h1_id

    # Cross-org source -> 404
    assert (
        cb.post(
            f"/api/v1/handovers/{h1_id}/carryover",
            headers={CSRF_HEADER_NAME: "csrf-b"},
            json={},
        ).status_code
        == 404
    )

    # Viewer 403 on mutations
    assert (
        cv.post(
            "/api/v1/handovers/carryover",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={},
        ).status_code
        == 403
    )

    actions = {a.action for a in db.audits}
    assert {"handover.created", "handover.signed_off", "handover.carried_over"}.issubset(actions)
