from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.hunting.workflow_contract import HUNT_STAGES
from app.modules.security.crypto import hash_token_sha256


def _make_client(*, role: str | None) -> TestClient:
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: MagicMock()
    if role is not None:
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
            token_hash=hash_token_sha256(f"tok-hw-{role}"),
            csrf_token_hash=hash_token_sha256(f"csrf-hw-{role}"),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        app.dependency_overrides[get_current_session] = lambda: (sess, user)
        app.dependency_overrides[require_csrf] = lambda: (sess, user)
    return TestClient(app)


def test_stages_endpoint_auth_and_order() -> None:
    assert len(HUNT_STAGES) == 10
    anon = _make_client(role=None)
    assert anon.get("/api/v1/hunting/workflow/stages").status_code == 401

    analyst = _make_client(role="analyst")
    resp = analyst.get("/api/v1/hunting/workflow/stages")
    assert resp.status_code == 200
    assert resp.json()["stages"] == list(HUNT_STAGES)


def test_stage_transitions_rbac_and_tlp_red_block() -> None:
    viewer = _make_client(role="viewer")
    assert (
        viewer.post(
            "/api/v1/hunting/workflow/validate-transition",
            json={"from_stage": "hypothesis_framing", "to_stage": "scope_and_window"},
            headers={CSRF_HEADER_NAME: "ok"},
        ).status_code
        == 403
    )

    analyst = _make_client(role="analyst")
    ok = analyst.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={"from_stage": "hypothesis_framing", "to_stage": "scope_and_window"},
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert ok.status_code == 200

    # Non-adjacent jump rejected
    jump = analyst.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={"from_stage": "hypothesis_framing", "to_stage": "evidence_pinning"},
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert jump.status_code == 422

    # TLP:RED external sharing hard-blocked
    red = analyst.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": "detection_and_handoff",
            "to_stage": "detection_and_handoff",
            "tlp": "TLP:RED",
            "external_share_requested": True,
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert red.status_code == 422

    # Analyst cannot close without admin/super_admin
    close_denied = analyst.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": "detection_and_handoff",
            "to_stage": "closure_and_retrospective",
            "actor_role": "analyst",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert close_denied.status_code == 403


def test_edge_provenance_validation() -> None:
    analyst = _make_client(role="analyst")
    ts = datetime.now(UTC).isoformat()

    valid = analyst.post(
        "/api/v1/hunting/workflow/validate-edge-provenance",
        json={
            "source_type": "feed_item",
            "source_ref": "INTEL-V2-001",
            "observed_at": ts,
            "confidence": "high",
            "defanged_indicator": "hxxp://portal-verify[.]example/login",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert valid.status_code == 200

    # Reject raw URL
    raw_url = analyst.post(
        "/api/v1/hunting/workflow/validate-edge-provenance",
        json={
            "source_type": "feed_item",
            "source_ref": "INTEL-V2-001",
            "observed_at": ts,
            "confidence": "high",
            "defanged_indicator": "http://portal-verify.example/login",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert raw_url.status_code == 422

    # Reject missing timestamp
    no_ts = analyst.post(
        "/api/v1/hunting/workflow/validate-edge-provenance",
        json={
            "source_type": "feed_item",
            "source_ref": "INTEL-V2-001",
            "confidence": "medium",
            "defanged_indicator": "198[.]51[.]100[.]7",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert no_ts.status_code == 422

    # Reject blank source_ref
    no_src = analyst.post(
        "/api/v1/hunting/workflow/validate-edge-provenance",
        json={
            "source_type": "feed_item",
            "source_ref": "   ",
            "observed_at": ts,
            "confidence": "low",
            "defanged_indicator": "198[.]51[.]100[.]7",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert no_src.status_code == 422


@pytest.mark.parametrize("idx", range(len(HUNT_STAGES) - 1))
def test_all_9_adjacent_forward_transitions_allowed(idx: int) -> None:
    from_stage = HUNT_STAGES[idx]
    to_stage = HUNT_STAGES[idx + 1]
    role = "admin" if to_stage == "closure_and_retrospective" else "analyst"
    client = _make_client(role=role)
    resp = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": from_stage,
            "to_stage": to_stage,
            "actor_role": role,
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert resp.status_code == 200
    assert resp.json()["allowed"] is True


@pytest.mark.parametrize("step", [2, 3, 9])
def test_skipped_forward_jumps_rejected_422(step: int) -> None:
    client = _make_client(role="admin")
    resp = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": HUNT_STAGES[0],
            "to_stage": HUNT_STAGES[step],
            "actor_role": "admin",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert resp.status_code == 422


def test_backward_jump_and_unknown_stage_rejected_422() -> None:
    client = _make_client(role="admin")
    backward_jump = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": "evidence_pinning",
            "to_stage": "scope_and_window",
            "actor_role": "admin",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert backward_jump.status_code == 422

    unknown = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": "hypothesis_framing",
            "to_stage": "nonexistent_stage",
            "actor_role": "admin",
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert unknown.status_code == 422


def test_closure_gate_super_admin_allowed_and_internal_tlp_red_allowed() -> None:
    admin = _make_client(role="admin")
    resp = admin.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={
            "from_stage": "detection_and_handoff",
            "to_stage": "closure_and_retrospective",
            "actor_role": "super_admin",
            "tlp": "TLP:RED",
            "external_share_requested": False,
        },
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert resp.status_code == 200
    assert resp.json()["tlp"] == "TLP:RED"


def test_missing_csrf_rejected_on_mutation() -> None:
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: MagicMock()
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
        token_hash=hash_token_sha256("tok-csrf-check"),
        csrf_token_hash=hash_token_sha256("expected-csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)

    # Unauthenticated check on stages remains 401
    anon = _make_client(role=None)
    assert anon.get("/api/v1/hunting/workflow/stages").status_code == 401

    # Missing CSRF header rejected
    no_csrf = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={"from_stage": "hypothesis_framing", "to_stage": "scope_and_window"},
    )
    assert no_csrf.status_code == 403

    # Invalid CSRF header rejected
    bad_csrf = client.post(
        "/api/v1/hunting/workflow/validate-transition",
        json={"from_stage": "hypothesis_framing", "to_stage": "scope_and_window"},
        headers={CSRF_HEADER_NAME: "wrong-token"},
    )
    assert bad_csrf.status_code == 403
