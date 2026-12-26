from __future__ import annotations

import importlib
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.modules.assets.matcher import (
    WatchlistEntry,
    match_candidates_against_watchlist,
    normalize_asset_value,
)
from app.modules.assets.router import router as assets_router
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)

assets_router_mod = importlib.import_module("app.modules.assets.router")


def _build_client(role: str = "analyst") -> tuple[TestClient, SimpleNamespace, SimpleNamespace]:
    app = FastAPI()
    app.include_router(assets_router, prefix="/api/v1")
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        email=f"{role}@threatnex.local",
        role=role,
        is_active=True,
        is_super_admin=False,
        custom_role_id=None,
    )
    sess = SimpleNamespace(id=uuid4(), user_id=user.id, csrf_token_hash="hash")
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[require_csrf] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: MagicMock()
    return TestClient(app), user, sess


def test_offline_matcher_covers_domain_cidr_asn_and_cpe() -> None:
    watchlist = [
        WatchlistEntry(
            asset_id="1",
            asset_code="AST-001",
            asset_type="domain",
            value="mod.gov.in",
            normalized_value=normalize_asset_value("domain", "mod.gov.in"),
            criticality="crown_jewel",
        ),
        WatchlistEntry(
            asset_id="2",
            asset_code="AST-002",
            asset_type="cidr",
            value="203.0.113.0/24",
            normalized_value=normalize_asset_value("cidr", "203.0.113.0/24"),
            criticality="high",
        ),
        WatchlistEntry(
            asset_id="3",
            asset_code="AST-003",
            asset_type="product_cpe",
            value="fortinet:fortios",
            normalized_value=normalize_asset_value("product_cpe", "fortinet:fortios"),
            criticality="crown_jewel",
        ),
    ]
    hits = match_candidates_against_watchlist(
        [
            "hxxps://portal[.]mod[.]gov[.]in/login",
            "203.0.113.45",
            "cpe:2.3:o:fortinet:fortios:7.2.4",
            "unrelated.example.org",
        ],
        watchlist,
    )
    assert len(hits) == 3
    reasons = {h["match_reason"] for h in hits}
    assert reasons == {"subdomain_match", "ip_in_cidr", "product_cpe_substring"}


def test_rbac_and_validation_guards() -> None:
    v_client, _u, _s = _build_client("viewer")
    assert (
        v_client.post(
            "/api/v1/assets",
            json={"asset_type": "domain", "value": "example.gov.in"},
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    a_client, _u, _s = _build_client("analyst")
    bad_cidr = a_client.post(
        "/api/v1/assets",
        json={"asset_type": "cidr", "value": "not-a-cidr"},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert bad_cidr.status_code == 422

    extra = a_client.post(
        "/api/v1/assets",
        json={"asset_type": "domain", "value": "example.gov.in", "extra_col": 1},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert extra.status_code == 422


def test_create_and_match_watchlist_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, _s = _build_client("analyst")
    monkeypatch.setattr(assets_router_mod, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(assets_router_mod, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(assets_router_mod, "has_module_action", lambda *_a, **_kw: True)

    fake_db = MagicMock()
    now = datetime.now(UTC)
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    fake_db.execute.return_value.scalar_one.return_value = 0

    def _refresh(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        obj.created_at = now  # type: ignore[attr-defined]
        obj.updated_at = now  # type: ignore[attr-defined]

    fake_db.refresh.side_effect = _refresh
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = client.post(
        "/api/v1/assets",
        json={
            "asset_type": "cidr",
            "value": "198.51.100.0/24",
            "criticality": "crown_jewel",
            "owner_team": "Perimeter Defense",
        },
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert created.status_code == 201
    assert created.json()["asset_code"] == "AST-001"

    stored = SimpleNamespace(
        id=uuid4(),
        organization_id=user.organization_id,
        asset_code="AST-001",
        asset_type="cidr",
        value="198.51.100.0/24",
        normalized_value="198.51.100.0/24",
        criticality="crown_jewel",
        owner_team="Perimeter Defense",
        notes=None,
        is_active=True,
        created_by_user_id=user.id,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalars.return_value.all.return_value = [stored]

    matched = client.post(
        "/api/v1/assets/match",
        json={"candidates": ["198.51.100.42", "8.8.8.8"]},
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert matched.status_code == 200
    body = matched.json()
    assert body["total_hits"] == 1
    assert body["hits"][0]["match_reason"] == "ip_in_cidr"
