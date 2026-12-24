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
from app.modules.hunting.v2_router import PIVOT_RULES_CATALOG
from app.modules.hunting.v2_router import router as hunting_v2_router

v2_mod = importlib.import_module("app.modules.hunting.v2_router")


def _build_client(role: str = "analyst") -> tuple[TestClient, SimpleNamespace, SimpleNamespace]:
    app = FastAPI()
    app.include_router(hunting_v2_router, prefix="/api/v1")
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


def test_pivot_rules_filter_and_rbac_guards() -> None:
    v_client, _u, _s = _build_client("viewer")
    all_rules = v_client.get("/api/v1/hunting/pivot-rules")
    assert all_rules.status_code == 200
    assert all_rules.json()["total"] == len(PIVOT_RULES_CATALOG)

    ip_rules = v_client.get("/api/v1/hunting/pivot-rules?artifact_type=ip")
    assert ip_rules.status_code == 200
    assert ip_rules.json()["total"] == 1
    assert ip_rules.json()["items"][0]["rule_id"] == "PR-IP-01"

    assert (
        v_client.post(
            "/api/v1/hunting/queue",
            json={
                "title": "Suspicious C2 IP",
                "artifact_type": "ip",
                "artifact_value": "198.51.100.22",
            },
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    a_client, _u, _s = _build_client("analyst")
    bad = a_client.post(
        "/api/v1/hunting/queue",
        json={
            "title": "Suspicious C2 IP",
            "artifact_type": "ip",
            "artifact_value": "198.51.100.22",
            "extra_key": True,
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert bad.status_code == 422


def test_queue_promote_internal_search_and_decision_flow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, user, _s = _build_client("analyst")
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(v2_mod, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(v2_mod, "record_audit_event", lambda _db, **kw: audits.append(kw))

    fake_db = MagicMock()
    now = datetime.now(UTC)
    fake_db.execute.return_value.scalar_one.return_value = 0

    def _refresh(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        if getattr(obj, "created_at", None) is None:
            obj.created_at = now  # type: ignore[attr-defined]
        obj.updated_at = now  # type: ignore[attr-defined]

    fake_db.refresh.side_effect = _refresh
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    # 1. Enqueue lead -> HQ-001
    created = client.post(
        "/api/v1/hunting/queue",
        json={
            "title": "ClickOnce lure domain observed in proxy logs",
            "artifact_type": "domain",
            "artifact_value": "updateversion.online",
            "priority": "critical",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert created.status_code == 201
    assert created.json()["queue_code"] == "HQ-001"
    assert audits[-1]["action"] == "hunt_queue.created"

    # 2. Promote queue item -> HUNT-0001
    q_item = SimpleNamespace(
        id=uuid4(),
        organization_id=user.organization_id,
        queue_code="HQ-001",
        title="ClickOnce lure domain observed in proxy logs",
        artifact_type="domain",
        artifact_value="updateversion.online",
        source_ref=None,
        priority="critical",
        status="queued",
        hypothesis=None,
        promoted_case_id=None,
        assigned_to_user_id=None,
        created_by_user_id=user.id,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = q_item
    fake_db.execute.return_value.scalar_one.return_value = 0

    def _flush_assign_id() -> None:
        for call in fake_db.add.call_args_list:
            obj = call.args[0]
            if getattr(obj, "id", None) is None:
                obj.id = uuid4()

    fake_db.flush.side_effect = _flush_assign_id

    promoted = client.post(
        f"/api/v1/hunting/queue/{q_item.id}/promote",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert promoted.status_code == 201
    p_data = promoted.json()
    assert p_data["hunt_case_code"] == "HUNT-0001"
    assert p_data["queue_item"]["status"] == "promoted"
    assert audits[-1]["action"] == "hunt_queue.promoted"

    # 3. Log internal SIEM search
    case_id = uuid4()
    fake_db.execute.return_value.scalar_one_or_none.return_value = SimpleNamespace(
        id=case_id, organization_id=user.organization_id
    )
    search_resp = client.post(
        f"/api/v1/hunting/cases/{case_id}/searches",
        json={
            "platform": "siem",
            "query_text": 'index=proxy dest_host="updateversion.online"',
            "time_window": "last_7d",
            "hit_count": 4,
            "finding_summary": "4 workstations queried staging domain.",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert search_resp.status_code == 201
    assert search_resp.json()["hit_count"] == 4
    assert audits[-1]["action"] == "hunt_search.logged"

    # 4. Upsert case decision
    fake_db.execute.return_value.scalar_one_or_none.side_effect = [
        SimpleNamespace(id=case_id, organization_id=user.organization_id),
        None,
    ]
    dec_resp = client.put(
        f"/api/v1/hunting/cases/{case_id}/decision",
        json={
            "verdict": "malicious",
            "confidence": "high",
            "rationale": "Confirmed active C2 beaconing across 4 internal hosts.",
            "recommended_actions": ["Isolate 4 hosts", "Block domain at proxy"],
            "escalated_to_ir": True,
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert dec_resp.status_code == 200
    assert dec_resp.json()["verdict"] == "malicious"
    assert dec_resp.json()["escalated_to_ir"] is True
    assert audits[-1]["action"] == "hunt_decision.recorded"
