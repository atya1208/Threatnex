from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AuditLog,
    IntelRequirement,
    OrgAsset,
    ShiftHandover,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.assets import router as assets_router
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.handovers import router as handovers_router
from app.modules.requirements import router as reqs_router
from app.modules.security.crypto import hash_token_sha256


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

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar_one(self) -> Any:
        return self._rows[0] if self._rows else 0


class _MiniDB:
    def __init__(self) -> None:
        self.assets: list[OrgAsset] = []
        self.reqs: list[IntelRequirement] = []
        self.handovers: list[ShiftHandover] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, OrgAsset):
            self.assets.append(obj)
        elif isinstance(obj, IntelRequirement):
            self.reqs.append(obj)
        elif isinstance(obj, ShiftHandover):
            self.handovers.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        return None

    def refresh(self, _obj: Any) -> None:
        return None

    def delete(self, _obj: Any) -> None:
        return None

    def execute(self, stmt: Any, *_args: Any, **_kwargs: Any) -> _ExecResult:
        sql = str(stmt)
        if "count(" in sql.lower():
            return _ExecResult([0])
        if "FROM org_assets" in sql:
            return _ExecResult(list(self.assets))
        if "FROM intel_requirements" in sql:
            return _ExecResult(list(self.reqs))
        if "FROM shift_handovers" in sql:
            return _ExecResult(list(self.handovers))
        return _ExecResult([])


def _build_client(
    db: _MiniDB,
    *,
    org_id: UUID,
    role: str,
    is_super_admin: bool = False,
) -> TestClient:
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        password_hash="not-used",
        display_name=role.title(),
        role=role,
        is_active=True,
        is_super_admin=is_super_admin,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-ok"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(
        app_env="testing",
        database_url="postgresql+psycopg://user:pass@localhost:5432/threatnex",
    )
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app)


def test_assets_match_rejects_viewer_and_missing_csrf_and_checks_module_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _MiniDB()
    org_id = uuid4()
    monkeypatch.setattr(assets_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer = _build_client(db, org_id=org_id, role="viewer")
    assert (
        viewer.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal.example.gov.in"]},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )

    analyst = _build_client(db, org_id=org_id, role="analyst")
    # Missing CSRF -> 403
    assert (
        analyst.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal.example.gov.in"]},
        ).status_code
        == 403
    )
    # Denied granular module action -> 403
    monkeypatch.setattr(assets_router, "has_module_action", lambda *_a, **_kw: False)
    assert (
        analyst.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal.example.gov.in"]},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )
    # Allowed -> 200
    monkeypatch.setattr(assets_router, "has_module_action", lambda *_a, **_kw: True)
    assert (
        analyst.post(
            "/api/v1/assets/match",
            json={"candidates": ["portal.example.gov.in"]},
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 200
    )


def test_requirements_and_handovers_enforce_has_module_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _MiniDB()
    org_id = uuid4()
    req_id = uuid4()
    ho_id = uuid4()
    monkeypatch.setattr(reqs_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(handovers_router, "set_tenant_context", lambda *_a, **_kw: None)

    # Deny all module actions -> 403 on every read & write route.
    monkeypatch.setattr(reqs_router, "has_module_action", lambda *_a, **_kw: False)
    monkeypatch.setattr(handovers_router, "has_module_action", lambda *_a, **_kw: False)

    analyst = _build_client(db, org_id=org_id, role="analyst")
    hdrs = {CSRF_HEADER_NAME: "csrf-ok"}

    assert analyst.get("/api/v1/requirements/summary").status_code == 403
    assert analyst.get("/api/v1/requirements").status_code == 403
    assert (
        analyst.post(
            "/api/v1/requirements",
            json={
                "requirement_type": "pir",
                "title": "India phishing",
                "question": "Track phishing infra targeting Indian banks?",
            },
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst.patch(
            f"/api/v1/requirements/{req_id}",
            json={"status": "in_progress"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert analyst.delete(f"/api/v1/requirements/{req_id}", headers=hdrs).status_code == 403

    assert analyst.get("/api/v1/handovers").status_code == 403
    assert (
        analyst.post(
            "/api/v1/handovers",
            json={"shift_label": "Day Shift", "summary": "Initial shift handover summary"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst.post(
            "/api/v1/handovers/carryover",
            json={"shift_label": "Night Shift"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        analyst.patch(
            f"/api/v1/handovers/{ho_id}",
            json={"summary": "Updated shift handover summary"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert analyst.post(f"/api/v1/handovers/{ho_id}/sign-off", headers=hdrs).status_code == 403

    # Viewer always receives 403 on mutations even if module action returns True.
    monkeypatch.setattr(reqs_router, "has_module_action", lambda *_a, **_kw: True)
    monkeypatch.setattr(handovers_router, "has_module_action", lambda *_a, **_kw: True)
    viewer = _build_client(db, org_id=org_id, role="viewer")
    assert (
        viewer.post(
            "/api/v1/requirements",
            json={
                "requirement_type": "pir",
                "title": "Blocked",
                "question": "Blocked for viewer?",
            },
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.post(
            "/api/v1/handovers",
            json={"shift_label": "Day Shift", "summary": "Blocked shift handover"},
            headers=hdrs,
        ).status_code
        == 403
    )

    # Super Admin with real granular_rbac check succeeds cleanly on reads & creates.
    monkeypatch.undo()
    monkeypatch.setattr(reqs_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(handovers_router, "set_tenant_context", lambda *_a, **_kw: None)
    super_admin = _build_client(db, org_id=org_id, role="admin", is_super_admin=True)
    assert super_admin.get("/api/v1/requirements").status_code == 200
    assert super_admin.get("/api/v1/handovers").status_code == 200
    assert (
        super_admin.post(
            "/api/v1/requirements",
            json={
                "requirement_type": "pir",
                "title": "India phishing",
                "question": "Track phishing infra targeting Indian banks?",
                "geo_tier": "P1_INDIA",
            },
            headers=hdrs,
        ).status_code
        == 201
    )
    assert (
        super_admin.post(
            "/api/v1/handovers",
            json={"shift_label": "Day Shift", "summary": "All clear on current shift"},
            headers=hdrs,
        ).status_code
        == 201
    )
