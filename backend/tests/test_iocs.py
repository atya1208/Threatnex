from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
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
from app.modules.iocs.schemas import IOCCreateRequest
from app.modules.iocs.service import create_or_merge_ioc, render_iocs_csv
from app.modules.iocs.validator import (
    IOCValidationError,
    neutralize_csv_cell,
    validate_and_normalize_ioc,
)
from app.modules.security.crypto import hash_token_sha256

iocs_router = importlib.import_module("app.modules.iocs.router")
iocs_service = importlib.import_module("app.modules.iocs.service")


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


@pytest.mark.parametrize(
    ("ioc_type", "raw_val", "expected_norm", "expected_defang"),
    [
        ("ipv4", "198[.]51[.]100[.]12", "198.51.100.12", "198[.]51[.]100[.]12"),
        ("ipv6", "2001:0DB8::0001", "2001:db8::1", "2001[:]db8[:][:]1"),
        ("domain", "EVIL[.]Example(.)ORG.", "evil.example.org", "evil[.]example[.]org"),
        (
            "url",
            "hxxps[:]//Bad[.]Example[.]ORG/payload?a=1",
            "https://bad.example.org/payload?a=1",
            "hxxps://bad[.]example[.]org/payload?a=1",
        ),
        (
            "md5",
            "D41D8CD98F00B204E9800998ECF8427E",
            "d41d8cd98f00b204e9800998ecf8427e",
            "d41d8cd98f00b204e9800998ecf8427e",
        ),
        (
            "sha1",
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
        (
            "sha256",
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "email",
            "Actor[@]Evil[.]Example[.]ORG",
            "actor@evil.example.org",
            "actor[@]evil[.]example[.]org",
        ),
    ],
)
def test_validator_accepts_all_8_types_and_defangs(
    ioc_type: str,
    raw_val: str,
    expected_norm: str,
    expected_defang: str,
) -> None:
    res = validate_and_normalize_ioc(ioc_type, raw_val)
    assert res.normalized_value == expected_norm
    assert res.defanged_value == expected_defang


@pytest.mark.parametrize(
    ("ioc_type", "bad_val"),
    [
        ("ipv4", "999.1.1.1"),
        ("ipv6", "not::valid::ipv6"),
        ("domain", "dropper.exe"),
        ("domain", "report.pdf"),
        ("domain", "198.51.100.12"),
        ("url", "javascript:alert(1)"),
        ("md5", "deadbeef"),
        ("sha1", "g" * 40),
        ("sha256", "a" * 32),
        ("email", "not-an-email"),
        ("ipv4", "1.2.3.4\n"),
    ],
)
def test_validator_rejects_invalid_iocs(ioc_type: str, bad_val: str) -> None:
    with pytest.raises(IOCValidationError):
        validate_and_normalize_ioc(ioc_type, bad_val)


def test_create_duplicate_409_vs_merge_sighting(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        iocs_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    actor_id = uuid4()
    first_seen = datetime.now(UTC) - timedelta(days=2)

    existing = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.5",
        normalized_value="198.51.100.5",
        defanged_value="198[.]51[.]100[.]5",
        source_name="Original SOC",
        status="active",
        severity="high",
        confidence=80,
        classification="tlp_amber",
        epistemic_label="observed_fact",
        tags=["c2"],
        first_seen_at=first_seen,
        last_seen_at=first_seen,
        sighting_count=1,
    )

    # Reject mode -> 409 with ioc_id
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = existing
    with pytest.raises(HTTPException) as exc:
        create_or_merge_ioc(
            fake_db,
            payload=IOCCreateRequest(
                ioc_type="ipv4",
                value="198[.]51[.]100[.]5",
                on_duplicate="reject",
                source_name="New Source",
            ),
            actor_org_id=org_id,
            actor_user_id=actor_id,
        )
    assert exc.value.status_code == 409
    assert str(existing.id) in str(exc.value.detail)

    # Merge mode -> increments sighting_count, merges tags, preserves source_name & first_seen_at
    merged, created_new = create_or_merge_ioc(
        fake_db,
        payload=IOCCreateRequest(
            ioc_type="ipv4",
            value="198[.]51[.]100[.]5",
            on_duplicate="merge_sighting",
            source_name="Ignored Override",
            tags=["C2", "Ransomware"],
        ),
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert created_new is False
    assert merged.sighting_count == 2
    assert merged.source_name == "Original SOC"
    assert merged.first_seen_at == first_seen
    assert merged.tags == ["c2", "ransomware"]
    assert audit_calls[-1]["action"] == "ioc.sighting_merged"


def test_csv_formula_injection_neutralization_and_defanged_export() -> None:
    assert neutralize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-2+3") == "'-2+3"
    assert neutralize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert neutralize_csv_cell("\tbad") == "'\tbad"
    assert neutralize_csv_cell("safe") == "safe"

    row = IOC(
        id=uuid4(),
        organization_id=uuid4(),
        ioc_type="url",
        raw_value="https://evil.example.org/x",
        normalized_value="https://evil.example.org/x",
        defanged_value="hxxps://evil[.]example[.]org/x",
        source_name="=EVIL_FORMULA()",
        status="active",
        severity="critical",
        confidence=95,
        classification="tlp_red",
        epistemic_label="observed_fact",
        tags=["malware"],
        description="+alert",
        sighting_count=3,
    )
    out = render_iocs_csv([row])
    assert "hxxps://evil[.]example[.]org/x" in out
    assert "'=EVIL_FORMULA()" in out
    assert "'+alert" in out
    assert "https://evil.example.org/x" not in out


def test_ioc_endpoints_rbac_csrf_ssrf_immutable_patch_and_export(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(iocs_router, "set_tenant_context", lambda *_a, **_kw: None)
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(iocs_router, "record_audit_event", lambda _db, **kw: audit_calls.append(kw))

    # Viewer cannot mutate
    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/iocs",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"ioc_type": "ipv4", "value": "198.51.100.1", "source_name": "SOC"},
        ).status_code
        == 403
    )

    # Missing CSRF blocked
    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert (
        analyst_client.post(
            "/api/v1/iocs",
            json={"ioc_type": "ipv4", "value": "198.51.100.1", "source_name": "SOC"},
        ).status_code
        == 403
    )

    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    # SSRF source_reference_url rejected
    assert (
        analyst_client.post(
            "/api/v1/iocs",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={
                "ioc_type": "ipv4",
                "value": "198.51.100.1",
                "source_name": "SOC",
                "source_reference_url": "http://169.254.169.254/latest/meta-data/",
            },
        ).status_code
        == 422
    )

    # Immutable fields rejected on PATCH (extra="forbid")
    assert (
        analyst_client.patch(
            f"/api/v1/iocs/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"normalized_value": "1.1.1.1"},
        ).status_code
        == 422
    )

    # Export returns attachment CSV
    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = []
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    exp_resp = analyst_client.get("/api/v1/iocs/export")
    assert exp_resp.status_code == 200
    assert "attachment;" in exp_resp.headers.get("Content-Disposition", "")
    assert "defanged_value" in exp_resp.text
