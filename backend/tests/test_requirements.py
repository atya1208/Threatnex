from __future__ import annotations

import importlib
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.requirements.router import router as requirements_router

req_router_mod = importlib.import_module("app.modules.requirements.router")


def _build_client(role: str = "analyst") -> tuple[TestClient, SimpleNamespace, SimpleNamespace]:
    app = FastAPI()
    app.include_router(requirements_router, prefix="/api/v1")
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        email=f"{role}@threatnex.local",
        role=role,
    )
    sess = SimpleNamespace(id=uuid4(), user_id=user.id, csrf_token_hash="hash")
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[require_csrf] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: MagicMock()
    return TestClient(app), user, sess


def test_viewer_cannot_create_requirement() -> None:
    client, _user, _sess = _build_client("viewer")
    resp = client.post(
        "/api/v1/requirements",
        json={
            "requirement_type": "pir",
            "title": "Track South Asia APT",
            "question": "Which defense portals were targeted in the last 7 days?",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp.status_code == 403


def test_extra_forbid_rejects_unknown_field() -> None:
    client, _user, _sess = _build_client("analyst")
    resp = client.post(
        "/api/v1/requirements",
        json={
            "requirement_type": "pir",
            "title": "Track South Asia APT",
            "question": "Which defense portals were targeted in the last 7 days?",
            "unexpected_field": "nope",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp.status_code == 422


def test_create_update_summary_and_delete_requirement(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, _sess = _build_client("analyst")
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(req_router_mod, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        req_router_mod,
        "record_audit_event",
        lambda _db, **kw: audits.append(kw),
    )

    fake_db = MagicMock()
    now = datetime.now(UTC)

    # 1. Create PIR-001
    fake_db.execute.return_value.scalar_one.return_value = 0

    def _fake_refresh(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        obj.created_at = now  # type: ignore[attr-defined]
        obj.updated_at = now  # type: ignore[attr-defined]

    fake_db.refresh.side_effect = _fake_refresh
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = client.post(
        "/api/v1/requirements",
        json={
            "requirement_type": "pir",
            "title": "Monitor SideWinder phishing infra",
            "question": "Are new ClickOnce lure domains targeting Indian defense entities?",
            "priority": "critical",
            "sector_focus": "Defense",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert created.status_code == 201
    data = created.json()
    assert data["requirement_code"] == "PIR-001"
    assert data["status"] == "open"
    assert audits[-1]["action"] == "requirement.created"

    # 2. Answer & update
    stored = SimpleNamespace(
        id=uuid4(),
        organization_id=user.organization_id,
        requirement_code="PIR-001",
        requirement_type="pir",
        title=data["title"],
        question=data["question"],
        priority="critical",
        status="open",
        requester_name=None,
        sector_focus="Defense",
        answer_summary=None,
        due_at=None,
        answered_at=None,
        created_by_user_id=user.id,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = stored

    updated = client.patch(
        f"/api/v1/requirements/{stored.id}",
        json={
            "status": "answered",
            "answer_summary": "Identified 2 active lure domains; indicators shared with SOC.",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert updated.status_code == 200
    u_data = updated.json()
    assert u_data["status"] == "answered"
    assert u_data["answered_at"] is not None
    assert audits[-1]["action"] == "requirement.updated"

    # 3. Summary KPI
    fake_db.execute.return_value.scalars.return_value.all.return_value = [stored]
    summary = client.get("/api/v1/requirements/summary")
    assert summary.status_code == 200
    assert summary.json() == {
        "total": 1,
        "open": 0,
        "in_progress": 0,
        "answered": 1,
        "closed": 0,
        "pir_count": 1,
        "rfi_count": 0,
        "critical_open": 0,
    }

    # 4. Delete
    deleted = client.delete(
        f"/api/v1/requirements/{stored.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert deleted.status_code == 204
    assert audits[-1]["action"] == "requirement.deleted"
