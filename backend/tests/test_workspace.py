from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AnalystNote, AnalystTask, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.security.crypto import hash_token_sha256

workspace_router = importlib.import_module("app.modules.workspace.router")


def _build_client(role: str) -> tuple[TestClient, User, UserSession]:
    org_id = uuid4()
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        role=role,
        is_active=True,
        created_at=datetime.now(UTC),
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("valid-csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    fake_db = MagicMock()
    manager = MagicMock(spec=DatabaseManager)
    manager.is_configured = True
    manager.create_session.return_value = fake_db
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def test_workspace_viewer_is_read_only_and_csrf_enforced() -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert viewer_client.post("/api/v1/workspace/tasks", json={"title": "x"}).status_code == 403
    assert (
        viewer_client.post(
            "/api/v1/workspace/notes",
            json={"title": "n", "content": "c", "epistemic_label": "observed_fact"},
        ).status_code
        == 403
    )

    analyst_client, _, _ = _build_client("analyst")
    # Missing CSRF rejected before handler runs
    assert analyst_client.post("/api/v1/workspace/tasks", json={"title": "x"}).status_code == 403
    assert (
        analyst_client.post(
            "/api/v1/workspace/notes",
            json={"title": "n", "content": "c", "epistemic_label": "observed_fact"},
        ).status_code
        == 403
    )


def test_workspace_task_crud_and_audit_events(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, sess = _build_client("analyst")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(workspace_router, "set_tenant_context", lambda *_a, **_kw: None)

    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        workspace_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    # Validation checks: blank title, invalid enum, extra field
    assert (
        client.post(
            "/api/v1/workspace/tasks",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title": "   "},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/workspace/tasks",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title": "Triage", "priority": "urgent"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/workspace/tasks",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title": "Triage", "organization_id": str(uuid4())},
        ).status_code
        == 422
    )

    now = datetime.now(UTC)

    def _populate_task(obj: object) -> None:
        if isinstance(obj, AnalystTask):
            obj.id = obj.id or uuid4()
            obj.created_at = now
            obj.updated_at = now

    fake_db = MagicMock()
    fake_db.refresh.side_effect = _populate_task
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = client.post(
        "/api/v1/workspace/tasks",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"title": "Hunt beacon", "priority": "high", "status": "todo"},
    )
    assert created.status_code == 201
    assert created.json()["title"] == "Hunt beacon"
    assert audits[-1]["action"] == "workspace.task_created"

    task_obj = AnalystTask(
        id=uuid4(),
        organization_id=user.organization_id,
        owner_user_id=user.id,
        title="Hunt beacon",
        description=None,
        status="todo",
        priority="high",
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = task_obj

    updated = client.patch(
        f"/api/v1/workspace/tasks/{task_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"status": "in_progress"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "in_progress"
    assert audits[-1]["action"] == "workspace.task_updated"

    deleted = client.delete(
        f"/api/v1/workspace/tasks/{task_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert deleted.status_code == 204
    assert audits[-1]["action"] == "workspace.task_deleted"

    # Cross-org / missing task -> 404
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    assert (
        client.delete(
            f"/api/v1/workspace/tasks/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 404
    )


def test_workspace_note_crud_epistemic_validation_and_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, user, sess = _build_client("analyst")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(workspace_router, "set_tenant_context", lambda *_a, **_kw: None)

    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        workspace_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    # Reject unknown epistemic_label & blank content
    assert (
        client.post(
            "/api/v1/workspace/notes",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title": "N", "content": "C", "epistemic_label": "rumor"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/workspace/notes",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"title": "N", "content": "   ", "epistemic_label": "hypothesis"},
        ).status_code
        == 422
    )

    now = datetime.now(UTC)

    def _populate_note(obj: object) -> None:
        if isinstance(obj, AnalystNote):
            obj.id = obj.id or uuid4()
            obj.created_at = now
            obj.updated_at = now

    fake_db = MagicMock()
    fake_db.refresh.side_effect = _populate_note
    # Cross-org linked task missing -> 404
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    bad_link = client.post(
        "/api/v1/workspace/notes",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "title": "Linked note",
            "content": "Testing link check",
            "epistemic_label": "source_claim",
            "task_id": str(uuid4()),
        },
    )
    assert bad_link.status_code == 404

    created = client.post(
        "/api/v1/workspace/notes",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "title": "Beacon hypothesis",
            "content": "Observed 60s callback jitter in proxy logs.",
            "epistemic_label": "analyst_assessment",
        },
    )
    assert created.status_code == 201
    assert created.json()["epistemic_label"] == "analyst_assessment"
    assert audits[-1]["action"] == "workspace.note_created"

    note_obj = AnalystNote(
        id=uuid4(),
        organization_id=user.organization_id,
        author_user_id=user.id,
        task_id=None,
        title="Beacon hypothesis",
        content="Observed 60s callback jitter in proxy logs.",
        epistemic_label="analyst_assessment",
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = note_obj

    deleted = client.delete(
        f"/api/v1/workspace/notes/{note_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert deleted.status_code == 204
    assert audits[-1]["action"] == "workspace.note_deleted"


def test_workspace_list_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, _ = _build_client("viewer")
    monkeypatch.setattr(workspace_router, "set_tenant_context", lambda *_a, **_kw: None)
    now = datetime.now(UTC)
    task = AnalystTask(
        id=uuid4(),
        organization_id=user.organization_id,
        owner_user_id=user.id,
        title="Review alert",
        description="Check IOC",
        status="todo",
        priority="critical",
        created_at=now,
        updated_at=now,
    )

    class _Exec:
        def __init__(self, scalar: object = None, rows: list[AnalystTask] | None = None) -> None:
            self._scalar = scalar
            self._rows = rows or []

        def scalar_one(self) -> object:
            return self._scalar

        def scalars(self) -> _Exec:
            return self

        def all(self) -> list[AnalystTask]:
            return self._rows

    fake_db = MagicMock()
    fake_db.execute.side_effect = [_Exec(scalar=1), _Exec(rows=[task])]
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.get("/api/v1/workspace/tasks?status=todo&priority=critical")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["priority"] == "critical"
