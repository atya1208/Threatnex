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
from app.modules.playbooks.presets import PLAYBOOK_PRESETS
from app.modules.playbooks.router import router as playbooks_router

pb_router_mod = importlib.import_module("app.modules.playbooks.router")


def _build_client(role: str = "analyst") -> tuple[TestClient, SimpleNamespace, SimpleNamespace]:
    app = FastAPI()
    app.include_router(playbooks_router, prefix="/api/v1")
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


def test_presets_catalog_has_all_10_workflows_and_3_playbooks() -> None:
    assert len(PLAYBOOK_PRESETS) == 13
    codes = {p["playbook_code"] for p in PLAYBOOK_PRESETS}
    for i in range(1, 11):
        assert f"WF-{i:03d}" in codes
    assert {"PB-001", "PB-002", "PB-003"}.issubset(codes)

    client, _u, _s = _build_client("viewer")
    resp = client.get("/api/v1/playbooks/presets?artifact_type=cve")
    assert resp.status_code == 200
    assert resp.json()["total"] == 2


def test_viewer_blocked_and_extra_forbid_enforced() -> None:
    v_client, _u, _s = _build_client("viewer")
    assert (
        v_client.post(
            "/api/v1/playbooks/presets/seed",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    a_client, _u, _s = _build_client("analyst")
    bad = a_client.post(
        "/api/v1/playbooks",
        json={
            "title": "Bad",
            "artifact_type": "ip",
            "goal": "Test extra forbid validation",
            "steps": [{"step": 1, "action": "check"}],
            "unknown_key": True,
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert bad.status_code == 422


def test_seed_idempotent_and_run_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, _s = _build_client("analyst")
    monkeypatch.setattr(pb_router_mod, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(pb_router_mod, "record_audit_event", lambda *_a, **_kw: None)

    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.side_effect = [
        uuid4(),
        uuid4(),
        *[None] * (len(PLAYBOOK_PRESETS) - 2),
    ]
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    seeded = client.post(
        "/api/v1/playbooks/presets/seed",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert seeded.status_code == 200
    assert seeded.json() == {
        "created": len(PLAYBOOK_PRESETS) - 2,
        "skipped_existing": 2,
        "total_presets": len(PLAYBOOK_PRESETS),
    }

    now = datetime.now(UTC)
    pb_id = uuid4()
    fake_db.execute.return_value.scalar_one_or_none.side_effect = None
    fake_db.execute.return_value.scalar_one_or_none.return_value = SimpleNamespace(
        id=pb_id,
        organization_id=user.organization_id,
        playbook_code="WF-001",
    )

    def _refresh(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        obj.created_at = now  # type: ignore[attr-defined]
        obj.updated_at = now  # type: ignore[attr-defined]

    fake_db.refresh.side_effect = _refresh

    started = client.post(
        f"/api/v1/playbooks/{pb_id}/runs",
        json={"target_value": "198.51.100.42", "notes": "Triage perimeter probe"},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert started.status_code == 201
    run_data = started.json()
    assert run_data["status"] == "in_progress"
    assert run_data["target_value"] == "198.51.100.42"

    stored_run = SimpleNamespace(
        id=uuid4(),
        organization_id=user.organization_id,
        playbook_id=pb_id,
        target_value="198.51.100.42",
        status="in_progress",
        completed_steps=[],
        notes="Triage perimeter probe",
        started_by_user_id=user.id,
        completed_at=None,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = stored_run

    done = client.patch(
        f"/api/v1/playbooks/runs/{stored_run.id}",
        json={"status": "completed", "completed_steps": [1, 2, 3, 4, 5]},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert done.status_code == 200
    assert done.json()["status"] == "completed"
    assert done.json()["completed_at"] is not None
