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
from app.modules.handovers.router import router as handovers_router

ho_router_mod = importlib.import_module("app.modules.handovers.router")


def _build_client(role: str = "analyst") -> tuple[TestClient, SimpleNamespace, SimpleNamespace]:
    app = FastAPI()
    app.include_router(handovers_router, prefix="/api/v1")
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


def test_viewer_blocked_and_extra_forbid() -> None:
    v_client, _u, _s = _build_client("viewer")
    assert (
        v_client.post(
            "/api/v1/handovers",
            json={"shift_label": "Night Shift", "summary": "All perimeter checks normal."},
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    a_client, _u, _s = _build_client("analyst")
    bad = a_client.post(
        "/api/v1/handovers",
        json={
            "shift_label": "Night Shift",
            "summary": "All perimeter checks normal.",
            "bogus": 123,
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert bad.status_code == 422


def test_create_sign_off_and_immutability_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, _s = _build_client("analyst")
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(ho_router_mod, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(ho_router_mod, "record_audit_event", lambda _db, **kw: audits.append(kw))

    fake_db = MagicMock()
    now = datetime.now(UTC)
    fake_db.execute.return_value.scalar_one.return_value = 0

    def _refresh(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        obj.created_at = now  # type: ignore[attr-defined]
        obj.updated_at = now  # type: ignore[attr-defined]

    fake_db.refresh.side_effect = _refresh
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = client.post(
        "/api/v1/handovers",
        json={
            "report_period": "daily",
            "shift_label": "2026-12-25 Morning CTI Sitrep",
            "summary": "Tracked SideWinder lure cluster and 2 critical KEV additions.",
            "top_cves": ["CVE-2026-21409"],
            "top_actors": ["SideWinder"],
            "metrics_snapshot": {"cases_opened": 2, "observables_added": 14},
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert created.status_code == 201
    assert created.json()["handover_code"] == "SITREP-001"
    assert audits[-1]["action"] == "handover.created"

    stored = SimpleNamespace(
        id=uuid4(),
        organization_id=user.organization_id,
        handover_code="SITREP-001",
        report_period="daily",
        shift_label="2026-12-25 Morning CTI Sitrep",
        summary="Tracked SideWinder lure cluster and 2 critical KEV additions.",
        top_themes=[],
        top_cves=["CVE-2026-21409"],
        top_malware=[],
        top_actors=["SideWinder"],
        open_actions=[],
        recommended_focus=[],
        metrics_snapshot={"cases_opened": 2, "observables_added": 14},
        status="draft",
        created_by_user_id=user.id,
        signed_off_by_user_id=None,
        signed_off_at=None,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = stored

    signed = client.post(
        f"/api/v1/handovers/{stored.id}/sign-off",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert signed.status_code == 200
    assert signed.json()["status"] == "signed_off"
    assert signed.json()["signed_off_at"] is not None
    assert audits[-1]["action"] == "handover.signed_off"

    # Immutable after sign-off
    edit_after = client.patch(
        f"/api/v1/handovers/{stored.id}",
        json={"summary": "Attempting to rewrite signed sitrep."},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert edit_after.status_code == 409

    second_sign = client.post(
        f"/api/v1/handovers/{stored.id}/sign-off",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert second_sign.status_code == 409
