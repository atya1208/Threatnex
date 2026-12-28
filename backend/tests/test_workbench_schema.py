from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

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
from app.modules.reports.workbench_schema import (
    CANONICAL_TEMPLATES,
    REPORT_TYPES,
    SECTION_BLOCK_KEYS,
    SECTION_BLOCKS,
    V1_STARTER_TEMPLATE_IDS,
    WorkbenchAutofillRequest,
    build_autofill_context,
    defang_text,
)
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
            token_hash=hash_token_sha256(f"tok-wb-{role}"),
            csrf_token_hash=hash_token_sha256(f"csrf-wb-{role}"),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        app.dependency_overrides[get_current_session] = lambda: (sess, user)
        app.dependency_overrides[require_csrf] = lambda: (sess, user)
    return TestClient(app)


def test_canonical_workbench_schema_integrity() -> None:
    assert len(REPORT_TYPES) == 12
    assert len(SECTION_BLOCKS) == 19
    assert len(CANONICAL_TEMPLATES) == 12

    tpl_ids = {t.template_id for t in CANONICAL_TEMPLATES}
    assert set(V1_STARTER_TEMPLATE_IDS).issubset(tpl_ids)
    for tpl in CANONICAL_TEMPLATES:
        assert set(tpl.default_sections).issubset(SECTION_BLOCK_KEYS)
        assert set(tpl.required_sections).issubset(SECTION_BLOCK_KEYS)
        assert set(tpl.optional_sections).issubset(SECTION_BLOCK_KEYS)
        assert tpl.output_format_options


def test_workbench_autofill_defangs_iocs() -> None:
    assert defang_text("http://portal-verify.example/login") == "hxxp://portal-verify[.]example/login"
    ctx = build_autofill_context(
        WorkbenchAutofillRequest(
            template_id="india_advisory_digest",
            hunt_ids=["TNX-HUNT-001"],
            iocs=["https://bad.example/c2", "198.51.100.7"],
            advisories=["CERT-In CIAD-2026-0001"],
            actors=["ExampleGroup"],
            watchlists=["India-BFSI"],
        )
    )
    assert ctx["defanged_iocs"] == ["hxxps://bad[.]example/c2", "198[.]51[.]100[.]7"]
    assert "http://" not in ctx["generated_sections"]["ioc_table"]
    assert "https://" not in ctx["generated_sections"]["ioc_table"]


def test_workbench_endpoints_rbac() -> None:
    anon = _make_client(role=None)
    assert anon.get("/api/v1/reports/workbench/catalog").status_code == 401

    viewer = _make_client(role="viewer")
    assert viewer.get("/api/v1/reports/workbench/catalog").status_code == 200
    assert (
        viewer.post(
            "/api/v1/reports/workbench/autofill",
            json={"template_id": "daily_threat_brief"},
            headers={CSRF_HEADER_NAME: "ok"},
        ).status_code
        == 403
    )

    analyst = _make_client(role="analyst")
    resp = analyst.post(
        "/api/v1/reports/workbench/autofill",
        json={"template_id": "daily_threat_brief", "iocs": ["http://evil.example"]},
        headers={CSRF_HEADER_NAME: "ok"},
    )
    assert resp.status_code == 200
    assert resp.json()["defanged_iocs"] == ["hxxp://evil[.]example"]
