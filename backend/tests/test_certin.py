from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import CertInAdvisory, IntelligenceItem, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.certin.parser import parse_certin_item
from app.modules.certin.service import sync_certin_from_ingested_items
from app.modules.security.crypto import hash_token_sha256

certin_router = importlib.import_module("app.modules.certin.router")
certin_service = importlib.import_module("app.modules.certin.service")


def test_certin_parser_extracts_civn_ciad_cves_severity_and_software() -> None:
    parsed = parse_certin_item(
        title="CIVN-2026-0042: High Severity Multiple Vulnerabilities in Apache HTTP Server",
        summary=(
            "Affects Apache HTTP Server, OpenSSL and curl. "
            "Related CVEs: cve-2026-1234, CVE-2026-5678, CVE-2026-1234."
        ),
        canonical_url="https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0042",
    )
    assert parsed.advisory_id == "CIVN-2026-0042"
    assert parsed.advisory_type == "vulnerability_note"
    assert parsed.severity == "high"
    assert parsed.cve_ids == ["CVE-2026-1234", "CVE-2026-5678"]
    assert len(parsed.affected_software) >= 1

    ciad = parse_certin_item(
        title="ciad 2026 007 critical alert",
        summary=None,
        canonical_url="https://www.cert-in.org.in/advisory/7",
    )
    assert ciad.advisory_id == "CIAD-2026-0007"
    assert ciad.advisory_type == "security_advisory"
    assert ciad.severity == "critical"


def test_sync_from_ingested_items_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        certin_service,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    org_id = uuid4()
    actor_id = uuid4()
    item = IntelligenceItem(
        id=uuid4(),
        organization_id=org_id,
        source_id=uuid4(),
        source_name_snapshot="CERT-In Advisories",
        external_id="CIVN-2026-0099",
        canonical_url="https://www.cert-in.org.in/CIVN-2026-0099",
        title="Multiple vulnerabilities in OpenSSH (CVE-2026-7777)",
        summary="High severity advisory affecting OpenSSH.",
        raw_categories=[],
        published_at=None,
        collected_at=datetime.now(UTC),
        content_hash="a" * 64,
        epistemic_label="source_claim",
    )

    fake_db = MagicMock()
    # First sync: no existing advisory
    fake_db.execute.return_value.scalars.return_value.all.return_value = [item]
    fake_db.execute.return_value.scalar_one_or_none.return_value = None

    scanned, created, skipped = sync_certin_from_ingested_items(
        fake_db,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        is_admin=True,
    )
    assert (scanned, created, skipped) == (1, 1, 0)
    assert audits[-1]["action"] == "certin.sync_completed"

    # Second sync: advisory already exists -> skipped idempotently
    fake_db.execute.return_value.scalar_one_or_none.return_value = uuid4()
    scanned2, created2, skipped2 = sync_certin_from_ingested_items(
        fake_db,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        is_admin=True,
    )
    assert (scanned2, created2, skipped2) == (1, 0, 1)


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


def test_certin_rbac_csrf_ssrf_triage_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert viewer_client.post("/api/v1/certin/advisories/sync-from-items").status_code == 403
    assert (
        viewer_client.post(
            "/api/v1/certin/advisories",
            json={
                "advisory_id": "CIVN-2026-0001",
                "advisory_type": "vulnerability_note",
                "title": "Test",
                "original_url": "https://www.cert-in.org.in/a",
            },
        ).status_code
        == 403
    )

    admin_client, admin, sess = _build_client("admin")
    # Missing CSRF -> 403
    assert admin_client.post("/api/v1/certin/advisories/sync-from-items").status_code == 403

    admin_client.app.dependency_overrides[require_csrf] = lambda: (sess, admin)  # type: ignore[attr-defined]
    monkeypatch.setattr(certin_router, "set_tenant_context", lambda *_a, **_kw: None)
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        certin_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    # SSRF rejection on original_url
    bad_url = admin_client.post(
        "/api/v1/certin/advisories",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "advisory_id": "CIVN-2026-0001",
            "advisory_type": "vulnerability_note",
            "title": "Bad URL",
            "original_url": "http://169.254.169.254/latest/meta-data/",
        },
    )
    assert bad_url.status_code == 422

    # Valid create + audit event
    now = datetime.now(UTC)

    def _populate(obj: object) -> None:
        if isinstance(obj, CertInAdvisory):
            obj.id = obj.id or uuid4()
            obj.collected_at = now
            obj.created_at = now
            obj.updated_at = now

    fake_db = MagicMock()
    fake_db.refresh.side_effect = _populate
    admin_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = admin_client.post(
        "/api/v1/certin/advisories",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "advisory_id": "civn 2026 12",
            "advisory_type": "vulnerability_note",
            "severity": "critical",
            "title": "Critical Advisory",
            "original_url": "https://www.cert-in.org.in/advisory/12",
            "cve_ids": ["cve-2026-1000", "CVE-2026-1000"],
            "scope": "shared",
        },
    )
    assert created.status_code == 201
    assert created.json()["advisory_id"] == "CIVN-2026-0012"
    assert created.json()["cve_ids"] == ["CVE-2026-1000"]
    assert created.json()["published_at"] is None
    assert audits[-1]["action"] == "certin.advisory_created"

    # Triage update + audit event
    adv_obj = CertInAdvisory(
        id=uuid4(),
        organization_id=None,
        advisory_id="CIVN-2026-0012",
        advisory_type="vulnerability_note",
        severity="critical",
        title="Critical Advisory",
        summary=None,
        affected_software=[],
        cve_ids=["CVE-2026-1000"],
        original_url="https://www.cert-in.org.in/advisory/12",
        published_at=None,
        collected_at=now,
        epistemic_label="source_claim",
        triage_status="new",
        created_by_user_id=admin.id,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = adv_obj

    patched = admin_client.patch(
        f"/api/v1/certin/advisories/{adv_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"triage_status": "actionable"},
    )
    assert patched.status_code == 200
    assert patched.json()["triage_status"] == "actionable"
    assert audits[-1]["action"] == "certin.advisory_updated"
