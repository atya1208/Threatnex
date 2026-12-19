from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    IntelligenceItem,
    User,
    UserSession,
    Vulnerability,
    VulnerabilityLink,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.vulnerabilities.schemas import (
    VulnerabilityCreateRequest,
    VulnerabilityLinkCreateRequest,
)
from app.modules.vulnerabilities.service import (
    add_vulnerability_link,
    create_vulnerability,
    normalize_cve_id,
    sync_vulnerabilities_from_sources,
    validate_cwe_ids,
)

vuln_router = importlib.import_module("app.modules.vulnerabilities.router")
vuln_service = importlib.import_module("app.modules.vulnerabilities.service")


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
    manager.check_connection.return_value = DatabaseHealthResult(
        configured=True,
        status="connected",
        latency_ms=4.0,
        detail="Connected",
    )
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def test_vuln_validation_ssrf_and_duplicate_409(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        vuln_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()
    fake_db = MagicMock()

    assert normalize_cve_id(" cve-2026-12345 ") == "CVE-2026-12345"
    with pytest.raises(ValueError, match="Invalid CVE ID"):
        normalize_cve_id("CVE-26-123")

    assert validate_cwe_ids(["cwe-79", "CWE-79", "cwe-89"]) == ["CWE-79", "CWE-89"]
    with pytest.raises(ValueError, match="Invalid CWE ID"):
        validate_cwe_ids(["BAD-CWE"])

    # Analyst cannot create shared vulnerability
    with pytest.raises(HTTPException) as exc:
        create_vulnerability(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=VulnerabilityCreateRequest(
                cve_id="CVE-2026-1001",
                title="Shared Flaw",
                source_name="NVD",
                is_shared=True,
            ),
        )
    assert exc.value.status_code == 403

    # SSRF internal URL rejected statically
    with pytest.raises(HTTPException) as ssrf_exc:
        create_vulnerability(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
            payload=VulnerabilityCreateRequest(
                cve_id="CVE-2026-1002",
                title="SSRF Check",
                source_name="NVD",
                source_reference_url="http://127.0.0.1/admin",
            ),
        )
    assert ssrf_exc.value.status_code == 422

    # Duplicate CVE returns 409
    existing = Vulnerability(
        id=uuid4(),
        organization_id=org_id,
        cve_id="CVE-2026-1003",
        title="Existing",
        source_name="NVD",
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = existing
    with pytest.raises(HTTPException) as dup_exc:
        create_vulnerability(
            fake_db,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            payload=VulnerabilityCreateRequest(
                cve_id="CVE-2026-1003",
                title="Dup",
                source_name="NVD",
            ),
        )
    assert dup_exc.value.status_code == 409


def test_vuln_link_no_leak_scoping_on_shared_cve(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        vuln_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()
    shared_vuln = Vulnerability(
        id=uuid4(),
        organization_id=None,
        cve_id="CVE-2026-2001",
        title="Shared Flaw",
        source_name="CISA",
    )

    # Linking org-private IOC to shared CVE with is_shared=True MUST force org-private link
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.20",
        normalized_value="198.51.100.20",
        defanged_value="198[.]51[.]100[.]20",
        source_name="Sensor",
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = ioc
    lnk_ioc = add_vulnerability_link(
        fake_db,
        vuln=shared_vuln,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="admin",
        payload=VulnerabilityLinkCreateRequest(
            link_type="ioc_link",
            ioc_id=str(ioc.id),
            source_name="Sensor",
            summary="Exploited from host",
            is_shared=True,
        ),
    )
    assert lnk_ioc.organization_id == org_id
    assert audit_calls[-1]["details"]["scoped_org_private"] is True  # type: ignore[index]

    # Linking org-private Campaign to shared CVE with is_shared=True MUST force org-private link
    camp = Campaign(
        id=uuid4(),
        organization_id=org_id,
        name="Private Op",
        slug="private-op",
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = camp
    lnk_camp = add_vulnerability_link(
        fake_db,
        vuln=shared_vuln,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="admin",
        payload=VulnerabilityLinkCreateRequest(
            link_type="campaign_link",
            campaign_id=str(camp.id),
            source_name="Internal Report",
            summary="Used in private op",
            is_shared=True,
        ),
    )
    assert lnk_camp.organization_id == org_id

    # Linking mismatched FK rejected with 422
    with pytest.raises(HTTPException) as bad_fk:
        add_vulnerability_link(
            fake_db,
            vuln=shared_vuln,
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="admin",
            payload=VulnerabilityLinkCreateRequest(
                link_type="external_advisory",
                ioc_id=str(ioc.id),
                source_name="Vendor",
                summary="Should fail",
            ),
        )
    assert bad_fk.value.status_code == 422


def test_sync_vulnerabilities_from_sources_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        vuln_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    user_id = uuid4()

    # Analyst cannot sync shared scope
    with pytest.raises(HTTPException) as exc:
        sync_vulnerabilities_from_sources(
            MagicMock(),
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
            is_shared=True,
        )
    assert exc.value.status_code == 403

    adv = CertInAdvisory(
        id=uuid4(),
        organization_id=None,
        advisory_id="CIVN-2026-0009",
        advisory_type="vulnerability_note",
        severity="high",
        title="CERT-In Advisory",
        original_url="https://www.cert-in.org.in/example",
        cve_ids=["CVE-2026-3001", "not-a-cve"],
    )
    item = IntelligenceItem(
        id=uuid4(),
        organization_id=org_id,
        source_id=uuid4(),
        source_name_snapshot="NVD Feed",
        canonical_url="https://example.org/item",
        title="Intel Item",
        cve_ids=["cve-2026-3001", "CVE-2026-3002"],
        severity_hint="critical",
    )
    camp = Campaign(
        id=uuid4(),
        organization_id=org_id,
        name="Campaign Z",
        slug="campaign-z",
        cve_ids=["CVE-2026-3002"],
    )

    class _ListExec:
        def __init__(self, rows: list[object]) -> None:
            self._rows = rows

        def scalars(self) -> _ListExec:
            return self

        def all(self) -> list[object]:
            return self._rows

    # First run: empty existing vulns & links
    added: list[object] = []

    def _add(obj: object) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()  # type: ignore[attr-defined]
        added.append(obj)

    db1 = MagicMock()
    db1.add.side_effect = _add
    db1.execute.side_effect = [
        _ListExec([adv]),
        _ListExec([item]),
        _ListExec([camp]),
        _ListExec([]),
        _ListExec([]),
    ]
    res1 = sync_vulnerabilities_from_sources(
        db1,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        is_shared=False,
    )
    assert res1["cves_discovered"] == 2
    assert res1["vulnerabilities_created"] == 2
    assert res1["links_created"] == 4
    assert res1["links_skipped"] == 0
    assert audit_calls[-1]["action"] == "vulnerability.sync_completed"

    # Second run: reuse created vulns & links -> idempotent (0 created, 4 skipped)
    created_vulns = [o for o in added if isinstance(o, Vulnerability)]
    created_links = [o for o in added if isinstance(o, VulnerabilityLink)]
    db2 = MagicMock()
    db2.execute.side_effect = [
        _ListExec([adv]),
        _ListExec([item]),
        _ListExec([camp]),
        _ListExec(created_vulns),
        _ListExec(created_links),
    ]
    res2 = sync_vulnerabilities_from_sources(
        db2,
        actor_org_id=org_id,
        actor_user_id=user_id,
        actor_role="analyst",
        is_shared=False,
    )
    assert res2["cves_discovered"] == 2
    assert res2["vulnerabilities_created"] == 0
    assert res2["vulnerabilities_existing"] == 4
    assert res2["links_created"] == 0
    assert res2["links_skipped"] == 4


def test_vuln_router_rbac_csrf_immutable_cve_and_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vuln_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer, _, _ = _build_client("viewer")
    assert viewer.post("/api/v1/vulnerabilities", json={}).status_code == 403
    assert viewer.post("/api/v1/vulnerabilities/sync-from-sources", json={}).status_code == 403

    analyst, user, sess = _build_client("analyst")
    # Missing CSRF rejected
    assert (
        analyst.post(
            "/api/v1/vulnerabilities",
            json={"cve_id": "CVE-2026-4001", "title": "T", "source_name": "NVD"},
        ).status_code
        == 403
    )

    analyst.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    # Immutable cve_id on PATCH rejected via extra="forbid"
    patch_bad = analyst.patch(
        f"/api/v1/vulnerabilities/{uuid4()}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"cve_id": "CVE-2026-9999"},
    )
    assert patch_bad.status_code == 422

    # Missing vulnerability returns 404
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert analyst.get(f"/api/v1/vulnerabilities/{uuid4()}").status_code == 404

    # Detail includes honest limitations when cvss_score, published_at, and links are missing
    now = datetime.now(UTC)
    v = Vulnerability(
        id=uuid4(),
        organization_id=user.organization_id,
        cve_id="CVE-2026-4002",
        title="Unscored vuln",
        severity="unknown",
        cvss_score=None,
        cwe_ids=[],
        affected_vendors=[],
        affected_products=[],
        exploitation_status="unknown",
        is_kev=False,
        remediation_status="unknown",
        source_name="NVD",
        published_at=None,
        confidence=50,
        epistemic_label="source_claim",
        classification="tlp_green",
        created_at=now,
        updated_at=now,
    )

    class _DetailExec:
        def __init__(self, scalar: object = None, rows: list[object] | None = None) -> None:
            self._scalar = scalar
            self._rows = rows or []

        def scalar_one_or_none(self) -> object:
            return self._scalar

        def scalars(self) -> _DetailExec:
            return self

        def all(self) -> list[object]:
            return self._rows

    fake_db2 = MagicMock()
    fake_db2.execute.side_effect = [_DetailExec(scalar=v), _DetailExec(rows=[])]
    analyst.app.dependency_overrides[get_auth_db_session] = lambda: fake_db2  # type: ignore[attr-defined]
    detail_resp = analyst.get(f"/api/v1/vulnerabilities/{v.id}")
    assert detail_resp.status_code == 200
    body = detail_resp.json()
    assert body["has_evidence_links"] is False
    assert any("CVSS score is not provided" in lim for lim in body["limitations"])
    assert any("Publication date is not provided" in lim for lim in body["limitations"])
    assert any("No provenance-backed" in lim for lim in body["limitations"])
