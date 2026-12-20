from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IOC, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.ioc_classification.engine import CLASSIFIER_VERSION, classify_ioc
from app.modules.ioc_classification.service import reclassify_org_iocs
from app.modules.ioc_imports.schemas import BulkImportRequest
from app.modules.ioc_imports.service import execute_bulk_import
from app.modules.iocs.schemas import IOCCreateRequest
from app.modules.iocs.service import create_or_merge_ioc
from app.modules.security.crypto import hash_token_sha256

cls_router = importlib.import_module("app.modules.ioc_classification.router")
cls_service = importlib.import_module("app.modules.ioc_classification.service")
iocs_service = importlib.import_module("app.modules.iocs.service")
ioc_imports_service = importlib.import_module("app.modules.ioc_imports.service")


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


def test_ip_classification_covers_rfc1918_cgnat_loopback_doc_ula_and_public() -> None:
    priv = classify_ioc("10.20.30.40")
    assert (priv.ioc_subtype, priv.network_scope, priv.is_routable) == (
        "private_rfc1918",
        "private",
        False,
    )
    assert priv.validation_status == "warning"

    cgnat = classify_ioc("100.64.1.2")
    assert (cgnat.ioc_subtype, cgnat.network_scope, cgnat.is_routable) == (
        "cgnat",
        "private",
        False,
    )
    assert "cgnat_range" in {w["code"] for w in cgnat.warnings}

    loop = classify_ioc("127.0.0.1")
    assert (loop.ioc_subtype, loop.network_scope, loop.is_routable) == (
        "loopback",
        "loopback",
        False,
    )

    doc = classify_ioc("198[.]51[.]100[.]12")
    assert (doc.ioc_subtype, doc.network_scope, doc.is_routable) == (
        "documentation_ip",
        "reserved",
        False,
    )
    assert "documentation_range" in {w["code"] for w in doc.warnings}

    ula = classify_ioc("fd00::1")
    assert (ula.ioc_subtype, ula.network_scope, ula.is_routable) == (
        "ula_ipv6",
        "private",
        False,
    )

    pub = classify_ioc("93.184.216.34")
    assert (pub.ioc_subtype, pub.network_scope, pub.is_routable) == (
        "public_ipv4",
        "public",
        True,
    )
    assert pub.validation_status == "valid"


def test_domain_url_hash_and_email_classifications() -> None:
    puny = classify_ioc("xn--80ak6aa92e.example.org")
    assert puny.ioc_subtype == "idn_punycode"
    assert "idn_punycode" in {w["code"] for w in puny.warnings}

    ddns = classify_ioc("beacon.duckdns.org")
    assert ddns.ioc_subtype == "dynamic_dns"
    assert "dynamic_dns_suffix" in {w["code"] for w in ddns.warnings}

    dga = classify_ioc("a9z8x7c6v5b4n3m2q1w0e.example.org")
    assert "high_entropy_label" in {w["code"] for w in dga.warnings}

    url_ip = classify_ioc("hxxp://192.168.1.10:8080/admin")
    assert url_ip.ioc_subtype == "url_with_ip_host"
    assert url_ip.network_scope == "private"
    assert url_ip.is_routable is False
    codes = {w["code"] for w in url_ip.warnings}
    assert {"plaintext_http_url", "non_standard_port", "non_routable_ip"}.issubset(codes)

    url_port = classify_ioc("https://evil.example.org:8443/login")
    assert url_port.ioc_subtype == "url_with_custom_port"
    assert "non_standard_port" in {w["code"] for w in url_port.warnings}

    url_userinfo = classify_ioc("https://user:pass@example.org/x")
    assert url_userinfo.validation_status == "invalid"

    empty_md5 = classify_ioc("d41d8cd98f00b204e9800998ecf8427e")
    assert empty_md5.ioc_subtype == "md5_hash"
    assert {"weak_hash_md5", "empty_file_hash"}.issubset({w["code"] for w in empty_md5.warnings})

    zero_sha256 = classify_ioc("0" * 64)
    assert zero_sha256.ioc_subtype == "sha256_hash"
    assert "placeholder_hash" in {w["code"] for w in zero_sha256.warnings}

    free_mail = classify_ioc("actor[@]gmail[.]com")
    assert free_mail.ioc_subtype == "free_webmail"
    assert "free_webmail_provider" in {w["code"] for w in free_mail.warnings}

    org_mail = classify_ioc("secops@acme-corp.org")
    assert org_mail.ioc_subtype == "organizational_email"
    assert org_mail.validation_status == "valid"


def test_m19_and_m20_auto_classify_on_ingest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(iocs_service, "record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr(ioc_imports_service, "record_audit_event", lambda *_a, **_kw: None)
    org_id = uuid4()
    actor_id = uuid4()

    # M19 create auto-classifies
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    ioc, created = create_or_merge_ioc(
        fake_db,
        payload=IOCCreateRequest(ioc_type="ipv4", value="10.0.0.5", source_name="SOC"),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert created is True
    assert ioc.ioc_subtype == "private_rfc1918"
    assert ioc.network_scope == "private"
    assert ioc.is_routable is False
    assert ioc.validation_status == "warning"
    assert ioc.classified_at is not None

    # M20 bulk import auto-classifies
    fake_db2 = MagicMock()
    fake_db2.execute.return_value.scalars.return_value.all.return_value = []
    batch, _ = execute_bulk_import(
        fake_db2,
        payload=BulkImportRequest(
            input_format="txt",
            content="user@gmail.com\n",
            source_name="Bulk",
        ),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert batch.created_count == 1
    added_iocs = [c.args[0] for c in fake_db2.add.call_args_list if isinstance(c.args[0], IOC)]
    assert added_iocs[0].ioc_subtype == "free_webmail"
    assert added_iocs[0].validation_status == "warning"


def test_classification_endpoints_inspect_cap_rbac_csrf_and_reclassify_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cls_router, "set_tenant_context", lambda *_a, **_kw: None)
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(cls_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw))

    # Missing CSRF blocked on /inspect
    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert (
        analyst_client.post(
            "/api/v1/ioc-classification/inspect",
            json={"entries": [{"value": "10.0.0.1"}]},
        ).status_code
        == 403
    )

    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    # 101 items rejected with 422
    over = analyst_client.post(
        "/api/v1/ioc-classification/inspect",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"entries": [{"value": f"10.0.0.{i % 250}"} for i in range(101)]},
    )
    assert over.status_code == 422

    # Valid inspect returns summary without DB writes
    ok = analyst_client.post(
        "/api/v1/ioc-classification/inspect",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"entries": [{"value": "93.184.216.34"}, {"value": "10.0.0.1"}, {"value": "bad.exe"}]},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["classifier_version"] == CLASSIFIER_VERSION
    assert body["summary"]["valid"] == 1
    assert body["summary"]["warning"] == 1
    assert body["summary"]["invalid"] == 1

    # Viewer blocked from /reclassify
    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/ioc-classification/reclassify",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"reclassify_all": True},
        ).status_code
        == 403
    )

    # Reclassify service emits audit event
    sample_ioc = IOC(
        id=uuid4(),
        organization_id=analyst.organization_id,
        ioc_type="ipv4",
        raw_value="198.51.100.1",
        normalized_value="198.51.100.1",
        defanged_value="198[.]51[.]100[.]1",
        source_name="SOC",
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = [sample_ioc]
    stats = reclassify_org_iocs(
        fake_db,
        actor_org_id=analyst.organization_id,  # type: ignore[arg-type]
        actor_user_id=analyst.id,
        reclassify_all=True,
    )
    assert stats["updated"] == 1
    assert stats["warning_count"] == 1
    assert audit_calls[-1]["action"] == "ioc_classification.reclassify_completed"
